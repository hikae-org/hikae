//! A mutator that knows how protobuf nests messages.
//!
//! Plain byte mutations seldom get past the lengths of nested messages: a third
//! version in the `base` of an operation, or a larger number in the header of an
//! entry, means changing two or three lengths to match. This mutator reads the
//! input as a tree of fields, edits the tree and writes it again, so the lengths
//! stay right. It knows nothing about the schema.

/// Edits `data[..size]` and returns the new length, as libFuzzer asks of a
/// custom mutator. The edits of fields depend only on the input and `seed`.
///
/// `bytes` is the mutator of libFuzzer. It takes half of the calls, and all
/// inputs that are not protobuf.
pub fn mutate(
    data: &mut [u8],
    size: usize,
    max_size: usize,
    seed: u32,
    bytes: fn(&mut [u8], usize, usize) -> usize,
) -> usize {
    let mut random = Random(u64::from(seed).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    if random.below(2) == 0 {
        return bytes(data, size, max_size);
    }
    let Some(mut message) = parse(&data[..size], 0).filter(|fields| !fields.is_empty()) else {
        return bytes(data, size, max_size);
    };
    edit(&mut message, &mut random, max_size, bytes);
    // Now and then one number takes a byte more than it needs. The format refuses such an
    // input whatever else is in it, so this is rare.
    let mut long_number = (random.below(32) == 0).then(|| random.below(16));
    let mut out = Vec::new();
    write(&message, &mut long_number, &mut out);
    if out.len() > max_size {
        return bytes(data, size, max_size);
    }
    data[..out.len()].copy_from_slice(&out);
    out.len()
}

/// Deeper than any message of the format.
const MAX_DEPTH: usize = 6;
/// Higher than any field number of the format.
const MAX_FIELD: u64 = 16;

#[derive(Clone)]
struct Field {
    number: u64,
    value: Value,
}

#[derive(Clone)]
enum Value {
    Number(u64),
    /// Takes eight bytes, whatever its value.
    Fixed(u64),
    Bytes(Vec<u8>),
    Message(Vec<Field>),
}

struct Random(u64);

impl Random {
    /// Xorshift, which is enough to choose edits.
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }
}

fn read_number(bytes: &mut &[u8]) -> Option<u64> {
    let mut number = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = bytes.split_first()?;
        *bytes = rest;
        number |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Some(number);
        }
    }
    None
}

/// Where the first field with this number and a length begins and ends, if everything
/// before it can be read.
pub fn field_with_bytes(data: &[u8], wanted: u64) -> Option<(usize, usize)> {
    let mut rest = data;
    while !rest.is_empty() {
        let start = data.len() - rest.len();
        let key = read_number(&mut rest)?;
        match key & 7 {
            0 => {
                read_number(&mut rest)?;
            }
            1 => rest = rest.get(8..)?,
            2 => {
                let len = usize::try_from(read_number(&mut rest)?).ok()?;
                rest = rest.get(len..)?;
                if key >> 3 == wanted {
                    return Some((start, data.len() - rest.len()));
                }
            }
            5 => rest = rest.get(4..)?,
            _ => return None,
        }
    }
    None
}

/// Reads bytes as a message, if they can be one. Bytes that hold an identifier
/// seldom can. When they are read as one, only numbers that are longer than
/// needed change when written back.
fn parse(mut bytes: &[u8], depth: usize) -> Option<Vec<Field>> {
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let key = read_number(&mut bytes)?;
        let number = key >> 3;
        if !(1..=MAX_FIELD).contains(&number) {
            return None;
        }
        let value = match key & 7 {
            0 => Value::Number(read_number(&mut bytes)?),
            1 => {
                let (number, rest) = bytes.split_first_chunk()?;
                bytes = rest;
                Value::Fixed(u64::from_le_bytes(*number))
            }
            2 => {
                let len = usize::try_from(read_number(&mut bytes)?).ok()?;
                let (inner, rest) = bytes.split_at_checked(len)?;
                bytes = rest;
                match parse(inner, depth + 1).filter(|_| depth < MAX_DEPTH) {
                    Some(message) => Value::Message(message),
                    None => Value::Bytes(inner.to_vec()),
                }
            }
            _ => return None,
        };
        fields.push(Field { number, value });
    }
    Some(fields)
}

/// Writes a number in the shortest form, or with one byte more when `long` has
/// counted down to it.
pub fn write_number(mut number: u64, long: &mut Option<usize>, out: &mut Vec<u8>) {
    while number >= 0x80 {
        out.push(number as u8 | 0x80);
        number >>= 7;
    }
    out.push(number as u8);
    match long {
        Some(0) => {
            *out.last_mut().expect("just pushed") |= 0x80;
            out.push(0);
            *long = None;
        }
        Some(left) => *left -= 1,
        None => {}
    }
}

fn write(message: &[Field], long: &mut Option<usize>, out: &mut Vec<u8>) {
    for field in message {
        let wire_type = match field.value {
            Value::Number(_) => 0,
            Value::Fixed(_) => 1,
            Value::Bytes(_) | Value::Message(_) => 2,
        };
        write_number(field.number << 3 | wire_type, long, out);
        match &field.value {
            Value::Number(number) => write_number(*number, long, out),
            Value::Fixed(number) => out.extend_from_slice(&number.to_le_bytes()),
            Value::Bytes(bytes) => {
                write_number(bytes.len() as u64, long, out);
                out.extend_from_slice(bytes);
            }
            Value::Message(inner) => {
                let mut bytes = Vec::new();
                write(inner, long, &mut bytes);
                write_number(bytes.len() as u64, long, out);
                out.extend_from_slice(&bytes);
            }
        }
    }
}

fn count_messages(message: &[Field]) -> usize {
    1 + message
        .iter()
        .map(|field| match &field.value {
            Value::Message(inner) => count_messages(inner),
            _ => 0,
        })
        .sum::<usize>()
}

/// The message number `left` in the order they begin, starting with this one.
fn message_at<'a>(message: &'a mut Vec<Field>, left: &mut usize) -> Option<&'a mut Vec<Field>> {
    if *left == 0 {
        return Some(message);
    }
    *left -= 1;
    for field in message {
        if let Value::Message(inner) = &mut field.value
            && let Some(found) = message_at(inner, left)
        {
            return Some(found);
        }
    }
    None
}

/// Adds one to the last number of a field, looking inside its messages.
fn change_a_number(field: &mut Field, random: &mut Random) -> bool {
    match &mut field.value {
        Value::Number(number) | Value::Fixed(number) => {
            *number = number.wrapping_add(1 + random.below(3) as u64);
            true
        }
        Value::Message(inner) => inner
            .iter_mut()
            .rev()
            .any(|field| change_a_number(field, random)),
        Value::Bytes(_) => false,
    }
}

/// Changes the last byte of the last identifier, hash or name of a field, looking inside its
/// messages.
fn change_bytes(field: &mut Field, random: &mut Random) -> bool {
    match &mut field.value {
        Value::Bytes(bytes) => match bytes.last_mut() {
            Some(byte) => {
                *byte = byte.wrapping_add(1 + random.below(3) as u8);
                true
            }
            None => false,
        },
        Value::Message(inner) => inner
            .iter_mut()
            .rev()
            .any(|field| change_bytes(field, random)),
        Value::Number(_) | Value::Fixed(_) => false,
    }
}

/// Numbers around the limits of the format and of its types.
const NUMBERS: [u64; 21] = [
    0,
    1,
    2,
    127,
    128,
    999,
    1000,
    1024,
    // Segments of 1, 64 and 1024 rows.
    36,
    64 * 36,
    1024 * 36,
    16384,
    65535,
    65536,
    4 << 20,
    (4 << 20) + 1,
    999_999_999,
    1_000_000_000,
    u32::MAX as u64,
    1 << 32,
    u64::MAX,
];

fn edit(
    message: &mut Vec<Field>,
    random: &mut Random,
    max_size: usize,
    bytes: fn(&mut [u8], usize, usize) -> usize,
) {
    // A field from anywhere in the input, to be put somewhere else.
    let mut any = random.below(count_messages(message));
    let donor = message_at(message, &mut any).and_then(|from| {
        let index = random.below(from.len());
        from.get(index).cloned()
    });
    let mut any = random.below(count_messages(message));
    let Some(target) = message_at(message, &mut any) else {
        return;
    };
    if target.is_empty() {
        target.extend(donor);
        return;
    }
    let index = random.below(target.len());
    match random.below(8) {
        // A second item of a list. Mostly it differs from the first, because lists of
        // the format refuse a repeat. Some of them tell their items apart by a number,
        // others by a hash or an identifier. With both, the copy in `deps` can be an
        // entry of another log.
        0 => {
            let mut copy = target[index].clone();
            let change = random.below(4);
            if change <= 1 {
                change_a_number(&mut copy, random);
            }
            if (1..=2).contains(&change) {
                change_bytes(&mut copy, random);
            }
            target.insert(index, copy);
        }
        1 => {
            target.remove(index);
        }
        2 => {
            let other = random.below(target.len());
            target.swap(index, other);
        }
        3 => {
            if let Some(donor) = donor {
                target.insert(index, donor);
            }
        }
        // Enough copies of a field to reach a limit on a count.
        4 => {
            let field = target[index].clone();
            let mut once = Vec::new();
            write(std::slice::from_ref(&field), &mut None, &mut once);
            // Thousands of copies only rarely: long inputs are slow.
            let copies = if random.below(32) == 0 {
                [999, 1000, 1023, 1024][random.below(4)]
            } else {
                2 + random.below(7)
            };
            let copies = copies.min(max_size / once.len());
            target.splice(index..index, std::iter::repeat_n(field, copies));
        }
        // Another field or another member of a oneof.
        5 => target[index].number = 1 + random.below(10) as u64,
        _ => match &mut target[index].value {
            Value::Number(number) | Value::Fixed(number) => {
                *number = match random.below(3) {
                    0 => NUMBERS[random.below(NUMBERS.len())],
                    1 => number.wrapping_add(1),
                    _ => random.next() >> random.below(64),
                }
            }
            Value::Bytes(value) => {
                let len = value.len();
                value.resize(len + 16, 0);
                let new_len = bytes(value, len, len + 16);
                value.truncate(new_len);
            }
            Value::Message(inner) => inner.clear(),
        },
    }
}
