//! Which numbers of other logs an entry has seen.

/// The place of a log in the order in which the logs became known.
pub(crate) type LogNo = u32;

/// For each entry, the largest number in every log that the entry or one before it names.
///
/// An entry shares all numbers that it does not raise with the entry before it. So it adds only a
/// few nodes for a name, however long the branch is and however often it forks.
#[derive(Debug, Clone)]
pub(crate) struct SeenNumbers(Vec<Node>);

/// The numbers of one entry: the top of a binary tree with a node for every log.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Seen(u32);

#[derive(Debug, Clone, Copy, Default)]
struct Node {
    seq: u64,
    next: [u32; 2],
}

impl Default for SeenNumbers {
    /// The first node stands for all that is not there. The nodes below it are itself.
    fn default() -> Self {
        Self(vec![Node::default()])
    }
}

impl SeenNumbers {
    /// 0 if no entry of the log was named.
    pub(crate) fn get(&self, seen: Seen, log: LogNo) -> u64 {
        let mut node = self.node(seen.0);
        for side in way_to(log) {
            node = self.node(node.next[side]);
        }
        node.seq
    }

    /// The same numbers, but at least `seq` for this log.
    pub(crate) fn raise(&mut self, seen: Seen, log: LogNo, seq: u64) -> Seen {
        if self.get(seen, log) >= seq {
            return seen;
        }
        let top = self.copy(seen.0);
        let mut node = top;
        for side in way_to(log) {
            let next = self.copy(self.node(node).next[side]);
            self.0[node as usize].next[side] = next;
            node = next;
        }
        self.0[node as usize].seq = seq;
        Seen(top)
    }

    fn node(&self, no: u32) -> Node {
        self.0[no as usize]
    }

    fn copy(&mut self, no: u32) -> u32 {
        let copy = u32::try_from(self.0.len()).expect("fewer names than fit into memory");
        self.0.push(self.node(no));
        copy
    }
}

/// The way from the top of the tree to a log. It gets longer by one step when the number of logs
/// doubles.
fn way_to(log: LogNo) -> impl Iterator<Item = usize> {
    let mut rest = u64::from(log) + 1;
    std::iter::from_fn(move || {
        let side = (rest % 2) as usize;
        rest /= 2;
        (rest > 0).then_some(side)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Many entries go on from the same one. If each had numbers of its own, there would be one
    /// for each entry and log.
    #[test]
    fn branches_share_their_numbers() {
        const MANY: u32 = 1000;
        let mut numbers = SeenNumbers::default();
        let mut trunk = Seen::default();
        for log in 0..MANY {
            assert_eq!(numbers.get(trunk, log), 0);
            trunk = numbers.raise(trunk, log, u64::from(log) + 1);
        }
        let branches: Vec<Seen> = (0..MANY)
            .map(|log| numbers.raise(trunk, log, u64::MAX))
            .collect();
        assert!(numbers.0.len() < 25_000, "{} nodes", numbers.0.len());

        for (no, branch) in (0..).zip(branches) {
            for log in 0..MANY {
                let expected = if log == no {
                    u64::MAX
                } else {
                    u64::from(log) + 1
                };
                assert_eq!(numbers.get(branch, log), expected);
            }
            assert_eq!(numbers.get(branch, MANY), 0);
            assert_eq!(numbers.get(branch, LogNo::MAX), 0);
        }
        // A smaller number changes nothing.
        let nodes = numbers.0.len();
        let same = numbers.raise(trunk, 7, 5);
        assert_eq!((numbers.get(same, 7), numbers.0.len()), (8, nodes));
    }
}
