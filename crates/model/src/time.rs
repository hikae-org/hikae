//! Logical times when entries name others that do not act.
//!
//! The logical time of an entry is larger by one than the largest one of the entries that it
//! *follows*: the one before it, and those that it names in `deps` and in `Settle`. These links are
//! called *real*.
//!
//! If a named entry does not act, all acting entries of its log with smaller numbers *replace* it,
//! except the entry that has the name and all that follow it by real links. This can close circles.
//! Then every replacement is left out that leads back to the entry with the name, all of them at
//! once.
//!
//! # Many names and many branches
//!
//! A thief can write tens of thousands of names and branches, and choose who follows whom. So all
//! links to replacements together would be too many. Here an entry with a name is an *owner*, and the
//! acting entries of the named log with smaller numbers are its *candidates*. A candidate either
//! replaces the name, and then the owner has a link to it, or it follows the owner, and then it leads
//! to the owner. There is nothing else.
//!
//! This helps to find the circles. Take some owners and some entries that are candidates of all of
//! them. Put the owners in a row, by the number of these entries that follow them, the smallest number
//! first. Then an owner leads to each of the entries, unless the entry follows this owner and all after
//! it in the row. For if the entry E follows the owner A, but not B, which comes after A, then another
//! entry F follows B, but not A, because at least as many follow B. So A leads to F, F to B, and B to
//! E. So one number for each entry is enough: the place of the last owner that it does not follow. The
//! row has a node for each such number, which leads to the entries with this number. An owner leads to
//! the first node with a number that is not smaller than its place. This is enough, because the entries
//! there follow all owners after that place, and so they lead on to the next node.
//!
//! Owners with different numbers in their names have different candidates. So there is a row for the
//! owners with the larger half of the numbers and the candidates of all of them, and then the same for
//! each half. If a log is named with a thousand different numbers, nobody is in more than 11 rows for
//! it.
//!
//! It also helps with the times. They are computed for one entry after another, each after all to
//! which it leads. Then the candidates of an owner that have a time already are the replacements that
//! do not lead back.
//!
//! # The work
//!
//! Who follows the owners is computed twice, for 64 owners at once. Each time, all entries and their
//! real links are looked at. What matters here is the number of owners, not that of their names, and an
//! owner without candidates does not count. For each of these blocks, a row looks at its candidates
//! only if owners from the block are in it. An entry is in one log, and is a candidate there in one row
//! for each halving. So all rows together look at no more entries than if all owners named the same
//! log: at most all entries for each block and each halving. Everything else is done once for each
//! entry, link or name, and at most once more for each halving.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::ops::Range;

use crate::input::LogId;
use crate::log::{EntryNo, Logs};

/// The acting entries that name others that do not act.
#[derive(Debug, Default)]
pub(crate) struct Owners {
    /// The logs of the named entries that have acting entries too, in their order.
    pub(crate) logs: Vec<LogId>,
    /// The names that have candidates. They are ordered by the log, and then by the number.
    pub(crate) names: Vec<Name>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Name {
    pub(crate) by: EntryNo,
    /// The place of the log in [`Owners::logs`].
    pub(crate) log: u32,
    /// The largest number that the entry names there. Smaller ones have no other replacements.
    pub(crate) seq: u64,
}

pub(crate) struct Times {
    /// By the number of the entry. It means nothing if the entry does not act.
    pub(crate) times: Vec<u64>,
    /// The last entries of branches that do not follow all owners for whom an entry after them would
    /// be another replacement.
    pub(crate) restless: BTreeSet<EntryNo>,
}

pub(crate) fn times(logs: &Logs, owners: &Owners) -> Times {
    let mut names = Names::new(owners);
    let mut real = Links::default();
    for no in 0..logs.len() {
        real.add(logs.follows(no));
        names.add_place(logs, no);
    }
    let (real, order) = in_order(logs, real);

    let owners = OwnerNumbers::new(owners, real.len());
    let followers = Followers::new(&real, &order, &owners);
    let mut rows = names.rows(logs, &real, &order, &followers);
    let mut visits: Vec<Visit> = (0..).zip(&rows).flat_map(Row::visits).collect();
    visits.sort_unstable_by_key(|visit| visit.block);
    followers.each_block(&visits, |visit, follows| {
        rows[visit.row as usize].count(visit, follows);
    });
    rows.iter_mut().for_each(Row::sort);
    followers.each_block(&visits, |visit, follows| {
        rows[visit.row as usize].find_last(visit, follows);
    });
    drop(visits);
    rows.iter_mut().for_each(Row::find_nodes);

    let others = links_of_rows(&owners, &rows, real.len());
    let restless = names.restless(logs, &rows);
    drop((rows, followers));
    let parts = Parts::new(others.len(), order.iter().copied(), |node, at| {
        let real = if (node as usize) < real.len() {
            real.of(node)
        } else {
            &[]
        };
        let other = || others.of(node).get(at - real.len());
        real.get(at).or_else(other).copied()
    });
    drop(others);
    Times {
        times: names.times(&real, &order, &parts),
        restless,
    }
}

struct Names<'a> {
    logs: Vec<NamedLog<'a>>,
    /// For each entry, the place of its log in `logs` if it is there.
    log_of: Vec<Option<u32>>,
    /// The same, and how many of the numbers there are not larger than that of the entry. `None` if
    /// it is not a candidate of anyone.
    places: Vec<Option<(u32, u32)>>,
}

struct NamedLog<'a> {
    id: LogId,
    /// Those with the smallest numbers first.
    names: &'a [Name],
    /// The different numbers in them, the smallest first.
    seqs: Vec<u64>,
}

impl NamedLog<'_> {
    /// The place of the number in this name.
    fn place(&self, name: &Name) -> usize {
        self.seqs.partition_point(|seq| *seq < name.seq)
    }

    /// The names with some of the numbers.
    fn names_with(&self, seqs: Range<usize>) -> &[Name] {
        let place = |no: usize| {
            let smaller = |name: &Name| self.seqs.get(no).is_none_or(|seq| name.seq < *seq);
            self.names.partition_point(smaller)
        };
        &self.names[place(seqs.start)..place(seqs.end)]
    }
}

impl<'a> Names<'a> {
    fn new(owners: &'a Owners) -> Self {
        let mut rest = owners.names.as_slice();
        let logs = (0..).zip(&owners.logs).map(|(no, id)| {
            let names;
            (names, rest) = rest.split_at(rest.partition_point(|name| name.log <= no));
            let mut seqs: Vec<u64> = names.iter().map(|name| name.seq).collect();
            seqs.dedup();
            NamedLog {
                id: *id,
                names,
                seqs,
            }
        });
        Self {
            logs: logs.collect(),
            log_of: Vec::new(),
            places: Vec::new(),
        }
    }

    /// Has to be called for one entry after another.
    fn add_place(&mut self, logs: &Logs, no: EntryNo) {
        let log = if let Some(before) = logs.before(no) {
            // It was accepted earlier.
            self.log_of[before as usize]
        } else {
            let id = logs.entry(no).at.log();
            let place = self.logs.binary_search_by_key(&id, |log| log.id).ok();
            place.map(|place| place as u32)
        };
        self.log_of.push(log);
        let place = log.and_then(|log| {
            let seqs = &self.logs[log as usize].seqs;
            let smaller = seqs.partition_point(|name| *name <= logs.seq(no));
            (smaller < seqs.len()).then_some((log, smaller as u32))
        });
        self.places.push(place);
    }

    fn rows(
        &self,
        logs: &Logs,
        real: &Links,
        order: &[EntryNo],
        followers: &Followers,
    ) -> Vec<Row> {
        let place = |no: EntryNo| self.places[no as usize];
        let mut is_needed = vec![false; self.places.len()];
        for no in order.iter().filter(|no| place(**no).is_some()) {
            is_needed[*no as usize] = true;
            // If an entry has the same place as one that it follows, and follows the same owners, it
            // stands for that one too.
            for target in real.of(*no) {
                if place(*target) == place(*no) && followers.class(*target) == followers.class(*no)
                {
                    is_needed[*target as usize] = false;
                }
            }
        }
        // These are needed to find out which of them are restless.
        for tip in self.logs.iter().flat_map(|log| logs.tips(log.id)) {
            is_needed[tip as usize] = place(tip).is_some();
        }
        let needed = order.iter().filter(|no| is_needed[**no as usize]);
        let mut entries: Vec<EntryNo> = needed.copied().collect();
        entries.sort_by_key(|no| place(*no));

        let mut rows = Vec::new();
        for (no, log) in (0..).zip(&self.logs) {
            // The places of the first number and of the one after the last.
            let mut rest = vec![(0, log.seqs.len())];
            while let Some((start, end)) = rest.pop() {
                let candidates = |start: usize, end: usize| {
                    let place_of = |seq: usize| {
                        let seq = Some((no, seq as u32));
                        entries.partition_point(|entry| place(*entry) < seq)
                    };
                    &entries[place_of(start)..place_of(end)]
                };
                if candidates(start, end).is_empty() {
                    continue;
                }
                let (smaller, larger) = if end - start == 1 {
                    (start..end, start..end)
                } else {
                    let middle = start.midpoint(end);
                    rest.extend([(start, middle), (middle, end)]);
                    (start..middle, middle..end)
                };
                let candidates = candidates(smaller.start, smaller.end);
                if !candidates.is_empty() {
                    rows.push(Row::new(log.names_with(larger), candidates, followers));
                }
            }
        }
        rows
    }

    fn times(&self, real: &Links, order: &[EntryNo], parts: &Parts) -> Vec<u64> {
        let mut place_in_order = vec![0u32; real.len()];
        for (place, no) in (0..).zip(order) {
            place_in_order[*no as usize] = place;
        }
        // For each owner, the places of its names. All numbers of a log are together there.
        let starts = self.logs.iter().scan(0, |end, log| {
            let start = *end;
            *end += log.seqs.len() as u32;
            Some(start)
        });
        let starts: Vec<u32> = starts.collect();
        let log_of = |place: u32| starts.partition_point(|start| *start <= place) - 1;
        let names = Links::new(real.len(), || {
            self.logs.iter().zip(&starts).flat_map(|(log, start)| {
                let names = log.names.iter();
                names.map(move |name| (name.by, start + log.place(name) as u32))
            })
        });
        let latest = self.logs.iter().map(|log| Largest(vec![0; log.seqs.len()]));
        let mut latest: Vec<Largest> = latest.collect();

        let mut times = vec![0u64; real.len()];
        let mut entries: Vec<EntryNo> = Vec::new();
        for part in parts.iter() {
            entries.clear();
            entries.extend(part.iter().filter(|node| (**node as usize) < real.len()));
            if entries.len() > 1 {
                entries.sort_unstable_by_key(|no| place_in_order[*no as usize]);
            }
            for no in &entries {
                let followed = real.of(*no).iter().map(|no| times[*no as usize]);
                let replaced = names.of(*no).iter().map(|place| {
                    let log = log_of(*place);
                    latest[log].up_to((place - starts[log]) as usize)
                });
                times[*no as usize] = followed.chain(replaced).max().unwrap_or(0) + 1;
            }
            // Only now, because the entries of the part lead to each other.
            for no in &entries {
                if let Some((log, place)) = self.places[*no as usize] {
                    latest[log as usize].add(place as usize, times[*no as usize]);
                }
            }
        }
        times
    }

    fn restless(&self, logs: &Logs, rows: &[Row]) -> BTreeSet<EntryNo> {
        let mut is_replacement = vec![false; self.places.len()];
        for candidate in rows.iter().flat_map(Row::replacements) {
            is_replacement[candidate.entry as usize] = true;
        }
        let tips = self.logs.iter().flat_map(|log| logs.tips(log.id));
        tips.filter(|tip| is_replacement[*tip as usize]).collect()
    }
}

/// The links to replacements, as far as they are needed. The nodes of the rows come after the
/// entries.
fn links_of_rows(owners: &OwnerNumbers, rows: &[Row], entries: usize) -> Links {
    let mut len = entries as u32;
    let rows = rows.iter().map(|row| {
        let first = len;
        len += row.nodes.len() as u32;
        (first, row)
    });
    let rows: Vec<(u32, &Row)> = rows.collect();
    Links::new(len as usize, || {
        rows.iter().copied().flat_map(|(first, row)| {
            let nodes = first + row.nodes.len() as u32;
            let node = move |last: u32| {
                let smaller = row.nodes.partition_point(|node| *node < last);
                first + smaller as u32
            };
            let from_owners = row.owners.iter().map(move |owner| {
                let by = owners.entries[owner.number as usize];
                (by, node(owner.place + 1))
            });
            // All candidates can follow this owner and those after it.
            let from_owners = from_owners.filter(move |(_, node)| *node < nodes);
            let replacements = row.replacements();
            let to_candidates = replacements.map(move |one| (node(one.last), one.entry));
            from_owners.chain(to_candidates)
        })
    })
}

/// The largest of the times that were added up to some place. It is a tree with the largest one of 1,
/// 2, 4 and so on places, as in the paper "A new data structure for cumulative frequency tables" by
/// Peter Fenwick.
struct Largest(Vec<u64>);

impl Largest {
    fn add(&mut self, mut place: usize, time: u64) {
        while let Some(largest) = self.0.get_mut(place) {
            *largest = time.max(*largest);
            place |= place + 1;
        }
    }

    fn up_to(&self, place: usize) -> u64 {
        let mut largest = 0;
        let mut end = place + 1;
        while end > 0 {
            largest = self.0[end - 1].max(largest);
            end &= end - 1;
        }
        largest
    }
}

/// The entries with names that have candidates. Each of them has one number, and one bit in the
/// blocks, however many names it has.
struct OwnerNumbers {
    entries: Vec<EntryNo>,
    /// By the number of the entry.
    numbers: Vec<Option<u32>>,
}

impl OwnerNumbers {
    fn new(owners: &Owners, entries: usize) -> Self {
        let mut numbers = Self {
            entries: Vec::new(),
            numbers: vec![None; entries],
        };
        for Name { by, .. } in &owners.names {
            let number = &mut numbers.numbers[*by as usize];
            if number.is_none() {
                *number = Some(numbers.entries.len() as u32);
                numbers.entries.push(*by);
            }
        }
        numbers
    }
}

/// A bit stands for each of a few owners.
type Bits = u64;
const BLOCK: u32 = Bits::BITS;

/// Who follows the owners.
struct Followers<'a> {
    owners: &'a OwnerNumbers,
    /// The entries of a class follow the same owners. Those in class 0 follow none. Each owner has a
    /// class of its own.
    classes: Vec<u32>,
    /// To the classes that a class follows. They have smaller numbers.
    links: Links,
}

impl<'a> Followers<'a> {
    fn new(real: &Links, order: &[EntryNo], owners: &'a OwnerNumbers) -> Self {
        let mut classes = vec![0u32; real.len()];
        let mut links = Links::default();
        links.add([]);
        for no in order {
            let targets = real.of(*no).iter().map(|target| classes[*target as usize]);
            let mut targets = targets.filter(|class| *class != 0);
            let first = targets.clone().next();
            let is_owner = owners.numbers[*no as usize].is_some();
            let class = if is_owner || targets.any(|class| Some(class) != first) {
                let targets = real.of(*no).iter().map(|target| classes[*target as usize]);
                links.add(targets.filter(|class| *class != 0));
                links.len() as u32 - 1
            } else {
                first.unwrap_or(0)
            };
            classes[*no as usize] = class;
        }
        Self {
            owners,
            classes,
            links,
        }
    }

    fn class(&self, no: EntryNo) -> u32 {
        self.classes[no as usize]
    }

    /// For each class the owners of the block that it follows. An owner follows itself here.
    fn follows(&self, block: u32, follows: &mut Vec<Bits>) {
        #[cfg(test)]
        tests::WORK.with_borrow_mut(|work| {
            work.blocks += 1;
            work.links += self.links.targets.len();
        });
        follows.clear();
        follows.resize(self.links.len(), 0);
        let first = (block * BLOCK) as usize;
        let owners = self.owners.entries.iter().skip(first).take(BLOCK as usize);
        let mut smallest = self.links.len() as u32;
        for (no, owner) in owners.enumerate() {
            let class = self.class(*owner);
            follows[class as usize] |= 1 << no;
            smallest = smallest.min(class);
        }
        for class in smallest..self.links.len() as u32 {
            let targets = self.links.of(class).iter();
            let targets = targets.map(|target| follows[*target as usize]);
            follows[class as usize] |= targets.fold(0, |all, one| all | one);
        }
    }

    /// The visits have to be ordered by their blocks.
    fn each_block(&self, visits: &[Visit], mut look: impl FnMut(&Visit, &[Bits])) {
        let mut follows = Vec::new();
        for visits in visits.chunk_by(|a, b| a.block == b.block) {
            self.follows(visits[0].block, &mut follows);
            visits.iter().for_each(|visit| look(visit, &follows));
        }
    }
}

/// Some owners, and some entries that are candidates of all of them.
struct Row {
    /// Ordered by their numbers.
    owners: Vec<RowOwner>,
    candidates: Vec<Candidate>,
    /// The different [`last`](Candidate::last) places of the replacements, the smallest first.
    nodes: Vec<u32>,
}

struct RowOwner {
    number: u32,
    /// First the number of candidates that follow it, then its place in the row.
    place: u32,
}

struct Candidate {
    entry: EntryNo,
    class: u32,
    /// The place after the last owner that it does not follow. 0 if it follows all.
    last: u32,
}

/// A row looks at its candidates for the owners in a block.
struct Visit {
    block: u32,
    row: u32,
    /// The part of [`Row::owners`] that is in the block.
    start: u32,
    end: u32,
}

impl Row {
    fn new(names: &[Name], candidates: &[EntryNo], followers: &Followers) -> Self {
        let owners = names.iter().map(|name| RowOwner {
            number: followers.owners.numbers[name.by as usize].expect("it has candidates"),
            place: 0,
        });
        let mut owners: Vec<RowOwner> = owners.collect();
        owners.sort_unstable_by_key(|owner| owner.number);
        let candidates = candidates.iter().map(|entry| Candidate {
            entry: *entry,
            class: followers.class(*entry),
            last: 0,
        });
        Self {
            owners,
            candidates: candidates.collect(),
            nodes: Vec::new(),
        }
    }

    fn visits((no, row): (u32, &Self)) -> Vec<Visit> {
        let block = |owner: &RowOwner| owner.number / BLOCK;
        let blocks = row.owners.chunk_by(|a, b| block(a) == block(b));
        let visits = blocks.scan(0, |end, owners| {
            let start = *end;
            *end += owners.len() as u32;
            Some(Visit {
                block: block(&owners[0]),
                row: no,
                start,
                end: *end,
            })
        });
        visits.collect()
    }

    fn count(&mut self, visit: &Visit, follows: &[Bits]) {
        self.count_visit();
        let owners = &mut self.owners[visit.start as usize..visit.end as usize];
        let bit = |owner: &RowOwner| owner.number % BLOCK;
        let all = owners.iter().fold(0, |all, owner| all | 1 << bit(owner));
        // 64 counters. The first number has the lowest bits of all of them.
        let mut counters: Vec<Bits> = Vec::new();
        for candidate in &self.candidates {
            let mut more = follows[candidate.class as usize] & all;
            for bits in &mut counters {
                if more == 0 {
                    break;
                }
                (*bits, more) = (*bits ^ more, *bits & more);
            }
            if more != 0 {
                counters.push(more);
            }
        }
        for owner in owners {
            let bits = (0..).zip(&counters);
            let count = bits.map(|(place, bits)| ((bits >> bit(owner)) as u32 & 1) << place);
            owner.place = count.sum();
        }
    }

    fn sort(&mut self) {
        let mut row: Vec<&mut RowOwner> = self.owners.iter_mut().collect();
        row.sort_unstable_by_key(|owner| owner.place);
        for (place, owner) in (0..).zip(row) {
            owner.place = place;
        }
    }

    fn find_last(&mut self, visit: &Visit, follows: &[Bits]) {
        self.count_visit();
        let owners = self.owners[visit.start as usize..visit.end as usize].iter();
        let owners = owners.map(|owner| (owner.place + 1, 1 << (owner.number % BLOCK)));
        let mut owners: Vec<(u32, Bits)> = owners.collect();
        owners.sort_unstable_by_key(|(place, _)| Reverse(*place));
        // With each place, the owners from there to the end of the row.
        let mut all = 0;
        for (_, bits) in &mut owners {
            all |= *bits;
            *bits = all;
        }
        for candidate in &mut self.candidates {
            if candidate.last > owners[0].0 {
                continue;
            }
            let missing = all & !follows[candidate.class as usize];
            let found = owners.partition_point(|(_, bits)| bits & missing == 0);
            let place = owners.get(found).map_or(0, |(place, _)| *place);
            candidate.last = candidate.last.max(place);
        }
    }

    /// Has to be called after [`find_last`](Self::find_last) for all blocks.
    fn find_nodes(&mut self) {
        self.nodes = self.replacements().map(|one| one.last).collect();
        self.nodes.sort_unstable();
        self.nodes.dedup();
    }

    /// The candidates that replace a name.
    fn replacements(&self) -> impl Iterator<Item = &Candidate> {
        self.candidates
            .iter()
            .filter(|candidate| candidate.last > 0)
    }

    #[cfg(test)]
    fn count_visit(&self) {
        tests::WORK.with_borrow_mut(|work| {
            work.visits += 1;
            work.candidates += self.candidates.len();
        });
    }

    #[cfg(not(test))]
    fn count_visit(&self) {}
}

/// The acting entries, each after all that it follows, and their real links.
///
/// The name of an entry contains its hash, so it is written after the entry, and real links cannot
/// close a circle. If there is one anyway, only the links to the entries right before stay in it.
fn in_order(logs: &Logs, real: Links) -> (Links, Vec<EntryNo>) {
    let acting = (0..logs.len()).filter(|no| logs.acts(*no));
    // Mostly the entries have come in such an order.
    if (0..logs.len()).all(|no| real.of(no).iter().all(|target| *target < no)) {
        return (real, acting.collect());
    }
    let parts = Parts::new(real.len(), acting, |no, at| real.of(no).get(at).copied());
    if parts.iter().all(|part| part.len() == 1) {
        return (real, parts.nodes);
    }
    let mut part_of = vec![0; real.len()];
    let mut order = Vec::with_capacity(parts.nodes.len());
    for (no, part) in (0u32..).zip(parts.iter()) {
        let start = order.len();
        order.extend(part);
        order[start..].sort_unstable_by_key(|entry| (logs.seq(*entry), *entry));
        for entry in part {
            part_of[*entry as usize] = no;
        }
    }
    let mut links = Links::default();
    for no in 0..logs.len() {
        let part = part_of[no as usize];
        let is_left = |target: &&EntryNo| {
            part_of[**target as usize] != part || logs.before(no) == Some(**target)
        };
        links.add(real.of(no).iter().filter(is_left).copied());
    }
    (links, order)
}

/// The links of nodes 0, 1, 2 and so on.
#[derive(Default)]
struct Links {
    ends: Vec<usize>,
    targets: Vec<u32>,
}

impl Links {
    /// From pairs of a node and a target. It goes through them twice.
    fn new<I>(len: usize, links: impl Fn() -> I) -> Self
    where
        I: Iterator<Item = (u32, u32)>,
    {
        let mut ends = vec![0; len];
        for (node, _) in links() {
            ends[node as usize] += 1;
        }
        let mut start = 0;
        for end in &mut ends {
            (start, *end) = (start + *end, start);
        }
        // Until here, these are the starts of the lists.
        let mut targets = vec![0; start];
        for (node, target) in links() {
            let end = &mut ends[node as usize];
            targets[*end] = target;
            *end += 1;
        }
        Self { ends, targets }
    }

    /// Adds the links of the next node.
    fn add(&mut self, targets: impl IntoIterator<Item = u32>) {
        self.targets.extend(targets);
        self.ends.push(self.targets.len());
    }

    fn len(&self) -> usize {
        self.ends.len()
    }

    fn of(&self, node: u32) -> &[u32] {
        nth(&self.targets, &self.ends, node as usize)
    }
}

/// Nodes that lead to each other are in one part. A part comes after all others to which it leads.
struct Parts {
    nodes: Vec<u32>,
    ends: Vec<usize>,
}

impl Parts {
    /// Finds the parts of all nodes to which the first ones lead. There are `len` nodes. `link` gives
    /// the link of a node at some place, as long as there is one.
    ///
    /// This is the algorithm from the paper "Depth-first search and linear graph algorithms" by
    /// Robert Tarjan. It does not call itself, because a way can be long.
    fn new(
        len: usize,
        first: impl IntoIterator<Item = u32>,
        link: impl Fn(u32, usize) -> Option<u32>,
    ) -> Self {
        const NEW: u32 = 0;
        const DONE: u32 = u32::MAX;
        let mut parts = Self {
            nodes: Vec::new(),
            ends: Vec::new(),
        };
        // The order in which the nodes are found, and the first node that each is known to lead to.
        let mut found = vec![NEW; len];
        let mut leads_to = vec![NEW; len];
        let mut count = NEW;
        // The nodes on the way from the first one, each with the place of the next link.
        let mut way: Vec<(u32, usize)> = Vec::new();
        // The nodes that were found, but are not in a part yet.
        let mut rest: Vec<u32> = Vec::new();
        for first in first {
            let mut next = (found[first as usize] == NEW).then_some(first);
            loop {
                if let Some(node) = next.take() {
                    count += 1;
                    found[node as usize] = count;
                    leads_to[node as usize] = count;
                    way.push((node, 0));
                    rest.push(node);
                }
                let Some((node, place)) = way.last_mut() else {
                    break;
                };
                let node = *node;
                if let Some(target) = link(node, *place) {
                    *place += 1;
                    if found[target as usize] == NEW {
                        next = Some(target);
                    } else {
                        let other = leads_to[target as usize];
                        leads_to[node as usize] = leads_to[node as usize].min(other);
                    }
                    continue;
                }
                way.pop();
                let first = leads_to[node as usize];
                if let Some((before, _)) = way.last() {
                    leads_to[*before as usize] = leads_to[*before as usize].min(first);
                }
                if first == found[node as usize] {
                    while let Some(member) = rest.pop() {
                        leads_to[member as usize] = DONE;
                        parts.nodes.push(member);
                        if member == node {
                            break;
                        }
                    }
                    parts.ends.push(parts.nodes.len());
                }
            }
        }
        parts
    }

    fn iter(&self) -> impl Iterator<Item = &[u32]> {
        (0..self.ends.len()).map(|no| nth(&self.nodes, &self.ends, no))
    }
}

/// `ends` divides the items into lists.
fn nth<'a>(items: &'a [u32], ends: &[usize], no: usize) -> &'a [u32] {
    let start = no.checked_sub(1).map_or(0, |before| ends[before]);
    &items[start..ends[no]]
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use wire::{DeviceId, EntryBody, EntryRef, EpochId, Hash32, LogHead, Op};

    use super::*;
    use crate::input::{Content, Entry};
    use crate::log::Arrival;

    /// What was looked at to find out who follows whom.
    #[derive(Debug, Default)]
    pub(super) struct Work {
        pub(super) blocks: usize,
        /// The real links in all blocks together.
        pub(super) links: usize,
        /// How often a row was looked at, and how many candidates it had each time.
        pub(super) visits: usize,
        pub(super) candidates: usize,
    }

    thread_local! {
        pub(super) static WORK: RefCell<Work> = RefCell::default();
    }

    fn work(logs: &Logs) -> Work {
        WORK.take();
        times(logs, &logs.owners());
        WORK.take()
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, end: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (self.0 >> 33) % end
        }
    }

    fn hash(no: u64) -> Hash32 {
        let mut hash = [7; 32];
        hash[..8].copy_from_slice(&no.to_be_bytes());
        Hash32(hash)
    }

    fn at(device: u64, seq: u64) -> EntryRef {
        EntryRef {
            device: DeviceId([device as u8; 32]),
            incarnation: 1,
            seq,
        }
    }

    #[derive(Default)]
    struct Writer {
        entries: Vec<Entry>,
    }

    impl Writer {
        /// Entries are named by their numbers here. `made_up` are names of entries that nobody has.
        fn write(
            &mut self,
            device: u64,
            before: Option<u64>,
            [deps, settled]: [&[u64]; 2],
            made_up: &[EntryRef],
        ) {
            let head = |no: &u64| self.entries[*no as usize].head();
            let before = before.map(|no| head(&no));
            let deps: BTreeSet<LogHead> = deps.iter().map(head).collect();
            let no = self.entries.len() as u64;
            let made_up = made_up.iter().map(|entry| LogHead {
                entry: *entry,
                hash: hash(u64::MAX - no),
            });
            let settled = settled.iter().map(head).chain(made_up);
            let ops = settled.map(|last| Op::Settle { last, count: 1 });
            self.entries.push(Entry {
                at: before.map_or(at(device, 1), |before| EntryRef {
                    seq: before.entry.seq + 1,
                    ..before.entry
                }),
                hash: hash(no),
                prev_hash: before.map_or(Hash32([0; 32]), |before| before.hash),
                epoch: EpochId {
                    number: 1,
                    hash: Hash32([1; 32]),
                },
                content: Content::Opened(EntryBody {
                    deps: deps.into_iter().collect(),
                    wall_time_ms: 0,
                    ops: ops.collect(),
                }),
            });
        }

        /// The logs after the entries have come in some order.
        fn finish(mut self, random: &mut Random) -> Logs {
            for end in (1..self.entries.len()).rev() {
                self.entries
                    .swap(end, random.below(end as u64 + 1) as usize);
            }
            self.finish_in_order().0
        }

        fn finish_in_order(self) -> (Logs, Arrival) {
            let mut logs = Logs::default();
            let mut arrival = Arrival::default();
            let len = self.entries.len();
            for entry in self.entries {
                logs.insert(entry, &mut arrival);
            }
            logs.finish(&mut arrival);
            assert_eq!(arrival.applied.len(), len);
            (logs, arrival)
        }
    }

    /// Branches of a few logs. Many entries have made-up names, and they name each other.
    fn many_names(count: u64, random: &mut Random) -> Logs {
        let mut writer = Writer::default();
        let devices = 1 + random.below(3);
        let names = 1 + random.below(4);
        let largest = [1, 3, 9, 100][random.below(4) as usize];
        let forks = 1 + random.below(6);
        for no in 0..count {
            let before = (no > 0 && random.below(6) >= forks).then(|| random.below(no));
            let mut real = || {
                let names = 0..if no > 0 { random.below(names) } else { 0 };
                names.map(|_| random.below(no)).collect::<Vec<u64>>()
            };
            let [deps, mut settled] = [real(), real()];
            settled.truncate(1);
            let made_up = (0..random.below(3)).map(|_| {
                let device = random.below(devices);
                at(device, 1 + random.below(largest))
            });
            let made_up: Vec<EntryRef> = made_up.collect();
            writer.write(random.below(devices), before, [&deps, &settled], &made_up);
        }
        writer.finish(random)
    }

    /// The times as the rules define them, with all replacements.
    fn slow_times(logs: &Logs, owners: &Owners) -> (Vec<u64>, BTreeSet<EntryNo>) {
        let len = logs.len() as usize;
        let reach = |links: &[Vec<EntryNo>], from: EntryNo| {
            let mut is_reached = vec![false; len];
            let mut rest = vec![from];
            while let Some(no) = rest.pop() {
                if !std::mem::replace(&mut is_reached[no as usize], true) {
                    rest.extend(&links[no as usize]);
                }
            }
            is_reached
        };
        let mut links: Vec<Vec<EntryNo>> = Vec::new();
        for no in 0..logs.len() {
            links.push(logs.follows(no).collect());
        }
        let real: Vec<Vec<bool>> = (0..logs.len()).map(|no| reach(&links, no)).collect();
        let is_replacement = |no: EntryNo, name: &Name| {
            let entry = logs.entry(no);
            entry.at.log() == owners.logs[name.log as usize]
                && entry.at.seq < name.seq
                && !real[no as usize][name.by as usize]
        };
        let mut replacements = Vec::new();
        for name in &owners.names {
            let found = (0..logs.len()).filter(|no| is_replacement(*no, name));
            replacements.extend(found.map(|no| (name.by, no)));
        }
        let mut all = links.clone();
        for (by, no) in &replacements {
            all[*by as usize].push(*no);
        }
        let all: Vec<Vec<bool>> = (0..logs.len()).map(|no| reach(&all, no)).collect();
        for (by, no) in &replacements {
            if !all[*no as usize][*by as usize] {
                links[*by as usize].push(*no);
            }
        }
        let mut times = vec![0; len];
        loop {
            let next = links.iter().map(|links| {
                let times = links.iter().map(|no| times[*no as usize]);
                times.max().unwrap_or(0) + 1
            });
            let next: Vec<u64> = next.collect();
            if next == times {
                break;
            }
            times = next;
        }
        let tips = owners.names.iter().flat_map(|name| {
            let tips = logs.tips(owners.logs[name.log as usize]);
            tips.filter(|tip| is_replacement(*tip, name))
        });
        (times, tips.collect())
    }

    #[test]
    fn times_are_as_the_rules_define_them() {
        let mut random = Random(1);
        let mut different = 0;
        for no in 0..400 {
            let len = [6, 12, 30][no % 3];
            let logs = many_names(len, &mut random);
            check(&logs);
            let times = times(&logs, &Owners::default()).times;
            different += usize::from(times != super::times(&logs, &logs.owners()).times);
        }
        assert!(different > 200, "{different}");
        let mut blocks = 0;
        for _ in 0..60 {
            let logs = many_names(150, &mut random);
            check(&logs);
            blocks += (work(&logs).blocks / 2).saturating_sub(1);
        }
        assert!(blocks > 30, "{blocks}");
    }

    fn check(logs: &Logs) {
        let owners = logs.owners();
        let (times, restless) = slow_times(logs, &owners);
        let found = super::times(logs, &owners);
        assert_eq!(found.times, times, "{owners:?}");
        assert_eq!(found.restless, restless, "{owners:?}");
    }

    /// An entry follows the first 64 owners, but none of the next ones.
    #[test]
    fn every_block_has_its_own_followers() {
        let mut writer = Writer::default();
        for no in 0..128 {
            writer.write(10 + no, None, [&[]; 2], &[at(1, 2 + no / 64)]);
        }
        let first: Vec<u64> = (0..64).collect();
        writer.write(1, None, [&first, &[]], &[]);
        let logs = writer.finish(&mut Random(1));
        check(&logs);
        let mut times = times(&logs, &logs.owners()).times;
        times.sort_unstable();
        assert_eq!(times, [[1; 64].as_slice(), &[2], &[3; 64]].concat());
    }

    /// Many names, and many branches of the log that they name. Either the ones or the others come
    /// first. Until all times are computed, no new entry may look at all that came before it.
    #[test]
    fn call_looks_at_few_entries() {
        const COUNT: u64 = 150;
        for branches_first in [false, true] {
            let mut writer = Writer::default();
            if branches_first {
                (0..COUNT).for_each(|_| writer.write(1, None, [&[]; 2], &[]));
            }
            for no in 0..COUNT {
                let before = writer.entries.len().checked_sub(1).filter(|_| no > 0);
                writer.write(2, before.map(|no| no as u64), [&[]; 2], &[at(1, 2)]);
            }
            if !branches_first {
                (0..COUNT).for_each(|_| writer.write(1, None, [&[COUNT - 1], &[]], &[]));
            }
            let (logs, arrival) = writer.finish_in_order();
            check(&logs);
            assert!(
                arrival.looked <= 3 * COUNT as usize + 2,
                "{}",
                arrival.looked
            );
        }
    }

    /// A thief chooses who follows whom. No order may cause more work than another one.
    #[test]
    fn work_does_not_depend_on_the_order() {
        const OWNERS: u64 = 640;
        // Each branch follows owners that are this far from each other.
        for step in [1, 64, 65, 321] {
            let mut writer = Writer::default();
            for no in 0..OWNERS {
                writer.write(10 + no % 200, None, [&[]; 2], &[at(1, 2 + no % 7)]);
            }
            for no in 0..OWNERS {
                let deps = [no * step % OWNERS, (no + 1) * step % OWNERS];
                writer.write(1, None, [&deps, &[]], &[]);
            }
            let logs = writer.finish(&mut Random(step));
            assert_eq!(work(&logs).blocks, 2 * OWNERS as usize / 64, "{step}");
        }
    }

    /// An entry can name a thousand logs. This must not cost more than if they were one.
    #[test]
    fn many_names_in_one_entry_are_one_owner() {
        const OWNERS: u64 = 256;
        const LOGS: u64 = 30;
        // One of eight has no candidates.
        let blocks = 2 * (OWNERS as usize * 7 / 8).div_ceil(64);
        // The numbers in the names are the same or different.
        for numbers in [1, 5] {
            let mut writer = Writer::default();
            for no in 0..OWNERS {
                // Half of the logs do not exist. A few owners name only such logs.
                let logs = if no % 8 == 0 {
                    LOGS..2 * LOGS
                } else {
                    0..2 * LOGS
                };
                let logs = logs.filter(|log| (no + log) % 3 > 0);
                let names = logs.map(|log| at(log, 2 + (no + log) % numbers));
                let names: Vec<EntryRef> = names.collect();
                writer.write(100 + no % 100, None, [&[]; 2], &names);
            }
            for no in 0..LOGS * 4 {
                writer.write(no % LOGS, None, [&[no, no + 1], &[]], &[]);
            }
            let logs = writer.finish(&mut Random(numbers));
            check(&logs);
            let links: usize = (0..logs.len()).map(|no| logs.follows(no).count()).sum();
            let candidates = LOGS as usize * 4;
            // All candidates have the smallest number, so they are in one row for each halving.
            let halvings = if numbers == 1 { 1 } else { 3 };

            let work = work(&logs);
            assert_eq!(work.blocks, blocks, "{work:?}");
            assert!(work.links <= links * work.blocks, "{work:?}");
            assert!(
                work.candidates <= candidates * halvings * work.blocks,
                "{work:?}"
            );
            assert!(
                work.visits <= LOGS as usize * halvings * work.blocks,
                "{work:?}"
            );
        }
    }

    /// If the owners of a log are only a few of all, only their blocks are looked at for it.
    #[test]
    fn rows_know_their_blocks() {
        const LOGS: u64 = 60;
        let mut writer = Writer::default();
        for no in 0..64 * LOGS / 4 {
            writer.write(100 + no % 100, None, [&[]; 2], &[at(no % LOGS, 2)]);
        }
        for log in 0..LOGS {
            writer.write(log, None, [&[log], &[]], &[]);
        }
        let logs = writer.finish(&mut Random(1));
        check(&logs);
        let work = work(&logs);
        assert_eq!(work.blocks, 2 * LOGS as usize / 4);
        // The 16 owners of a log are in one block, or in two that come one after the other.
        assert!(work.visits <= 2 * 2 * LOGS as usize, "{work:?}");
    }
}
