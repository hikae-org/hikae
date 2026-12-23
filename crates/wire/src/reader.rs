//! A protobuf reader that borrows from its input, and checks for repeated fields.
//!
//! Generated decoders skip unknown fields, cut numbers to the field size, accept
//! numbers with more bytes than needed and let the last duplicate win. They also build
//! all nested values before a limit can be checked. None of that is acceptable for data
//! from other devices.

use crate::WireError;

pub(crate) struct Fields<'a> {
    rest: &'a [u8],
}

pub(crate) struct Field<'a> {
    pub number: u32,
    value: Value<'a>,
}

enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
    Fixed64(u64),
    /// The format does not use 32-bit values.
    Fixed32,
}

impl<'a> Fields<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    fn field(&mut self) -> Result<Field<'a>, WireError> {
        let key = u32::try_from(self.number()?).map_err(|_| WireError::Malformed)?;
        let number = key >> 3;
        if number == 0 {
            return Err(WireError::Malformed);
        }
        let value = match key & 7 {
            0 => Value::Number(self.number()?),
            1 => {
                let bytes = self.bytes(8)?.try_into().expect("8 bytes were asked for");
                Value::Fixed64(u64::from_le_bytes(bytes))
            }
            2 => {
                let len = self.number()?;
                Value::Bytes(self.bytes(len)?)
            }
            5 => self.bytes(4).map(|_| Value::Fixed32)?,
            _ => return Err(WireError::Malformed),
        };
        Ok(Field { number, value })
    }

    fn number(&mut self) -> Result<u64, WireError> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = self.rest.split_first().ok_or(WireError::Malformed)?;
            self.rest = rest;
            let bits = u64::from(byte & 0x7f);
            if bits << shift >> shift != bits {
                return Err(WireError::Malformed);
            }
            value |= bits << shift;
            if byte & 0x80 == 0 {
                // Without this last byte, the number would be the same.
                if byte == 0 && shift > 0 {
                    return Err(WireError::NotCanonical);
                }
                return Ok(value);
            }
        }
        Err(WireError::Malformed)
    }

    fn bytes(&mut self, len: u64) -> Result<&'a [u8], WireError> {
        let len = usize::try_from(len).map_err(|_| WireError::Malformed)?;
        let (bytes, rest) = self
            .rest
            .split_at_checked(len)
            .ok_or(WireError::Malformed)?;
        self.rest = rest;
        Ok(bytes)
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<Field<'a>, WireError>;

    fn next(&mut self) -> Option<Self::Item> {
        (!self.rest.is_empty()).then(|| self.field())
    }
}

impl<'a> Field<'a> {
    pub fn u64(self) -> Option<u64> {
        match self.value {
            Value::Number(number) => Some(number),
            _ => None,
        }
    }

    pub fn fixed64(self) -> Option<u64> {
        match self.value {
            Value::Fixed64(number) => Some(number),
            _ => None,
        }
    }

    pub fn i64(self) -> Option<i64> {
        self.u64().map(u64::cast_signed)
    }

    pub fn u32(self) -> Option<u32> {
        self.u64()?.try_into().ok()
    }

    pub fn u16(self) -> Option<u16> {
        self.u64()?.try_into().ok()
    }

    pub fn bool(self) -> Option<bool> {
        match self.u64()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub fn bytes(self) -> Option<&'a [u8]> {
        match self.value {
            Value::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub fn array<const N: usize>(self) -> Option<[u8; N]> {
        self.bytes()?.try_into().ok()
    }

    /// The bytes of an element of the repeated field `name`.
    pub fn element(self, name: &'static str) -> Result<&'a [u8], WireError> {
        self.bytes().ok_or(WireError::BadValue(name))
    }

    pub fn unknown(&self) -> WireError {
        WireError::UnknownField(self.number)
    }
}

/// The value of a field that may occur only once.
pub(crate) struct Slot<T> {
    name: &'static str,
    value: Option<T>,
}

impl<T> Slot<T> {
    pub fn new(name: &'static str) -> Self {
        Self { name, value: None }
    }

    pub fn scalar<'a>(
        &mut self,
        field: Field<'a>,
        parse: impl FnOnce(Field<'a>) -> Option<T>,
    ) -> Result<(), WireError> {
        let name = self.name;
        self.fill(|| parse(field).ok_or(WireError::BadValue(name)))
    }

    pub fn message<'a>(
        &mut self,
        field: Field<'a>,
        decode: impl FnOnce(&'a [u8]) -> Result<T, WireError>,
    ) -> Result<(), WireError> {
        let name = self.name;
        self.fill(|| decode(field.bytes().ok_or(WireError::BadValue(name))?))
    }

    fn fill(&mut self, value: impl FnOnce() -> Result<T, WireError>) -> Result<(), WireError> {
        if self.value.is_some() {
            return Err(WireError::DuplicateField(self.name));
        }
        self.value = Some(value()?);
        Ok(())
    }

    pub fn required(self) -> Result<T, WireError> {
        self.value.ok_or(WireError::MissingField(self.name))
    }

    /// Like [`Slot::required`], but zero and empty values count as missing too.
    pub fn required_nonzero(self) -> Result<T, WireError>
    where
        T: Default + PartialEq,
    {
        let name = self.name;
        let value = self.required()?;
        if value == T::default() {
            return Err(WireError::MissingField(name));
        }
        Ok(value)
    }

    pub fn optional(self) -> Option<T> {
        self.value
    }

    pub fn or_zero(self) -> T
    where
        T: Default,
    {
        self.value.unwrap_or_default()
    }
}

/// Rejects a list in which two items have the same key.
pub(crate) fn check_distinct<T, K: Ord>(
    items: &[T],
    name: &'static str,
    key: impl Fn(&T) -> K,
) -> Result<(), WireError> {
    // An item takes at least two bytes on the wire and a reference takes eight, so this
    // needs at most four times the length of the list.
    let mut sorted: Vec<&T> = items.iter().collect();
    sorted.sort_unstable_by_key(|item| key(item));
    if sorted.windows(2).any(|pair| key(pair[0]) == key(pair[1])) {
        return Err(WireError::DuplicateItem(name));
    }
    Ok(())
}

/// Counts a repeated field before anything is allocated for its elements.
pub(crate) fn check_count(
    bytes: &[u8],
    number: u32,
    what: &'static str,
    max: usize,
) -> Result<(), WireError> {
    let mut count = 0;
    for field in Fields::new(bytes) {
        count += usize::from(field?.number == number);
        if count > max {
            return Err(WireError::OverLimit { what, max });
        }
    }
    Ok(())
}
