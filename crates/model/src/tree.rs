//! Which folder lies in which one.
//!
//! The operations that place folders are carried out in their order, and each remembers where
//! the folder was before. When an older operation arrives, the later ones are undone, and then
//! all of them are carried out again. This is the algorithm from the paper "A highly-available
//! move operation for replicated trees" by Martin Kleppmann and others.
//!
//! Files and links are not here. Nothing lies in them, so they never close a circle.

use std::collections::BTreeMap;

use wire::{NodeId, Op};

use crate::log::{Logs, OpNo};
use crate::snapshot::Order;

/// The number of a folder, in the order in which the folders became known. It must not decide
/// anything that others can see.
type FolderNo = u32;

#[derive(Debug, Clone, Default)]
pub(crate) struct Tree {
    /// The folders that an operation on a folder names, also as a parent.
    numbers: BTreeMap<NodeId, FolderNo>,
    folders: Folders,
    /// All operations that place a folder, also those without an effect: they can have one after
    /// an older operation has arrived.
    steps: BTreeMap<Order, Step>,
}

/// An operation that places a folder.
#[derive(Debug, Clone)]
struct Step {
    op: OpNo,
    is_move: bool,
    folder: FolderNo,
    parent: FolderNo,
    /// The place before this step.
    before: Option<Place>,
    /// This is the first `Create` of the folder.
    is_first: bool,
    /// The step did not place the folder. For a `Move`, the only reason is a circle.
    is_skipped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    by: OpNo,
    parent: FolderNo,
}

/// The folders after the last step that was carried out.
#[derive(Debug, Clone, Default)]
struct Folders {
    folders: Vec<Folder>,
    /// The same places, to find circles.
    forest: Forest,
}

#[derive(Debug, Clone)]
struct Folder {
    id: NodeId,
    is_created: bool,
    place: Option<Place>,
}

impl Folder {
    fn parent(&self) -> Option<FolderNo> {
        self.place.map(|place| place.parent)
    }
}

/// Operations that are carried out already, but have to be taken back or have another place in the
/// order now.
#[derive(Debug, Clone, Default)]
pub(crate) struct Late {
    /// The operations of entries that do not act any more, where they were in the order.
    pub(crate) gone: Vec<Order>,
    /// Where an operation was, and where it is now.
    pub(crate) reordered: Vec<(Order, Order)>,
}

/// What new operations have changed.
#[derive(Debug, Default)]
pub(crate) struct Moved {
    /// The folders with another place, each with the operation that places it and the parent.
    pub(crate) places: Vec<(NodeId, Option<(OpNo, NodeId)>)>,
    /// With `true`, the new moves that are skipped and the known ones that were not skipped until
    /// now. With `false`, those that are not skipped any more.
    pub(crate) skipped: Vec<(OpNo, bool)>,
}

/// Collects what is needed for [`Moved`] while steps are undone and carried out.
#[derive(Debug, Default)]
struct Before {
    /// Where the folders of these steps were at first.
    places: BTreeMap<FolderNo, Option<Place>>,
    /// The same as in [`Moved`].
    skipped: Vec<(OpNo, bool)>,
}

impl Tree {
    /// Adds operations on folders, and changes others. Each `Create` or `Move` of an acting entry
    /// has to come here once, and again whenever its place in the order changes. However many there
    /// are, the later operations are undone only once.
    ///
    /// For those that are gone, the answer does not tell whether they were skipped.
    pub(crate) fn change(&mut self, logs: &Logs, old: Late, ops: Vec<OpNo>) -> Moved {
        let mut ops: Vec<(Order, OpNo)> = ops.into_iter().map(|no| (logs.order(no), no)).collect();
        ops.sort_unstable();
        let mut before = Before::default();
        let mut late: Vec<(Order, Step)> = Vec::new();
        let reordered = old.reordered.iter().flat_map(|(old, new)| [old, new]);
        let first_old = old.gone.iter().chain(reordered).min().copied();
        for (order, op) in ops {
            let (id, parent, is_move) = match logs.op(op) {
                Some(Op::Create { node, parent, .. }) => (*node, *parent, false),
                Some(Op::Move { node, parent, .. }) => (*node, *parent, true),
                _ => continue,
            };
            let is_known = self.numbers.contains_key(&id);
            let mut step = Step {
                op,
                is_move,
                folder: self.number(id),
                parent: self.number(parent),
                before: None,
                is_first: false,
                is_skipped: false,
            };
            // After the first late step, all others would be undone anyway.
            if is_known || !late.is_empty() || first_old.is_some() {
                late.push((order, step));
            } else {
                // No step names this folder, so for them it does not matter when it gets here.
                self.folders.carry_out(&mut step, &mut before);
                self.steps.insert(order, step);
            }
        }
        let first_late = late.first().map(|(order, _)| *order);
        if let Some(first) = first_late.into_iter().chain(first_old).min() {
            self.undo_from(first, &mut before);
            for order in &old.gone {
                self.take_out(order);
            }
            // All of them go before the first one comes back: it can get the place of another one.
            let reordered = old.reordered.iter();
            let reordered = reordered.map(|(old, new)| (*new, self.take_out(old)));
            let reordered: Vec<_> = reordered.collect();
            let steps = reordered.into_iter();
            late.extend(steps.filter_map(|(order, step)| Some((order, step?))));
            self.steps.extend(late);
            self.carry_out_from(first, &mut before);
        }
        self.compare(before)
    }

    /// Takes out a step that is undone.
    fn take_out(&mut self, order: &Order) -> Option<Step> {
        let step = self.steps.remove(order);
        debug_assert!(step.is_some(), "no step has this place: {order:?}");
        step
    }

    /// Undoes this step and all after it. They stay in [`steps`](Self::steps), where some can be
    /// added, changed or taken out now.
    fn undo_from(&mut self, first: Order, before: &mut Before) {
        let steps = self.steps.range(first..).rev();
        self.folders.undo(steps.map(|(_, step)| step), before);
    }

    /// Carries out this step and all after it.
    fn carry_out_from(&mut self, first: Order, before: &mut Before) {
        for (_, step) in self.steps.range_mut(first..) {
            self.folders.carry_out(step, before);
        }
    }

    fn compare(&self, before: Before) -> Moved {
        let folder = |no: FolderNo| &self.folders.folders[no as usize];
        let places = before.places.into_iter().filter_map(|(no, before)| {
            let Folder { id, place, .. } = folder(no);
            let view = |place: &Place| (place.by, folder(place.parent).id);
            (*place != before).then(|| (*id, place.as_ref().map(view)))
        });
        Moved {
            places: places.collect(),
            skipped: before.skipped,
        }
    }

    fn number(&mut self, id: NodeId) -> FolderNo {
        *self
            .numbers
            .entry(id)
            .or_insert_with(|| self.folders.add(id))
    }

    /// How often a folder was turned or passed on the way to the top of its tree.
    #[cfg(test)]
    pub(crate) fn steps(&self) -> usize {
        self.folders.forest.steps
    }

    pub(crate) fn is_skipped(&self, order: Order) -> bool {
        self.steps.get(&order).is_some_and(|step| step.is_skipped)
    }

    /// Every `Move` that would have closed a circle.
    pub(crate) fn skipped(&self) -> impl Iterator<Item = OpNo> {
        let skipped = |step: &&Step| step.is_move && step.is_skipped;
        self.steps.values().filter(skipped).map(|step| step.op)
    }
}

impl Folders {
    fn add(&mut self, id: NodeId) -> FolderNo {
        self.folders.push(Folder {
            id,
            is_created: false,
            place: None,
        });
        self.forest.add()
    }

    /// Everything before this step in the order is carried out, and nothing after it that has
    /// to do with this folder.
    fn carry_out(&mut self, step: &mut Step, before: &mut Before) {
        let folder = &mut self.folders[step.folder as usize];
        before.places.entry(step.folder).or_insert(folder.place);
        step.before = folder.place;
        let mut is_needed = true;
        if !step.is_move {
            step.is_first = !folder.is_created;
            folder.is_created = true;
            // A `Create` gives a place only if there is none yet, and only the first one does.
            is_needed = step.is_first && folder.place.is_none();
        }
        let from = folder.parent();
        let was_skipped = step.is_skipped;
        step.is_skipped = !is_needed || !self.forest.relink(step.folder, from, step.parent);
        if !step.is_skipped {
            self.folders[step.folder as usize].place = Some(Place {
                by: step.op,
                parent: step.parent,
            });
        }
        if step.is_move && step.is_skipped != was_skipped {
            before.skipped.push((step.op, step.is_skipped));
        }
    }

    /// Undoes the last steps that were carried out. The latest one comes first.
    fn undo<'a>(&mut self, steps: impl Iterator<Item = &'a Step>, before: &mut Before) {
        // The forest follows in the end, so a folder that has moved often moves only once there.
        let mut parents: BTreeMap<FolderNo, Option<FolderNo>> = BTreeMap::new();
        for step in steps {
            let folder = &mut self.folders[step.folder as usize];
            before.places.entry(step.folder).or_insert(folder.place);
            parents.entry(step.folder).or_insert(folder.parent());
            if step.is_first {
                folder.is_created = false;
            }
            // If the step was skipped, this is where the folder is now.
            folder.place = step.before;
        }
        let parent = |no: FolderNo| self.folders[no as usize].parent();
        parents.retain(|no, old| *old != parent(*no));
        for no in parents.keys() {
            self.forest.cut(*no);
        }
        for no in parents.keys() {
            if let Some(parent) = parent(*no) {
                self.forest.link(*no, parent);
            }
        }
    }
}

/// Trees in which the top of a node is found without going up node by node. There is no limit on
/// the depth of folders, and one entry can have a thousand operations on the deepest ones.
///
/// These are the link-cut trees of Sleator and Tarjan. Each tree is divided into paths that lead
/// down. The nodes of a path are in a search tree, ordered by their depth. Whatever a node is
/// needed for, its path to the top becomes one search tree with this node as its root. On average,
/// this takes about as many steps as the number of nodes has bits.
#[derive(Debug, Clone, Default)]
struct Forest {
    nodes: Vec<Links>,
    /// How often a node was turned or passed.
    #[cfg(test)]
    steps: usize,
}

/// The neighbours of a node in the search tree of its path.
#[derive(Debug, Clone, Copy, Default)]
struct Links {
    /// First the nodes of the path that are above this one, then those below it.
    sides: [Option<FolderNo>; 2],
    /// The parent in the search tree. The root of the search tree has the folder here in which
    /// the whole path lies.
    up: Option<FolderNo>,
}

const ABOVE: usize = 0;
const BELOW: usize = 1;

impl Forest {
    fn add(&mut self) -> FolderNo {
        let no = FolderNo::try_from(self.nodes.len()).expect("fewer folders than fit into memory");
        self.nodes.push(Links::default());
        no
    }

    fn node(&mut self, no: FolderNo) -> &mut Links {
        &mut self.nodes[no as usize]
    }

    fn count_step(&mut self) {
        #[cfg(test)]
        {
            self.steps += 1;
        }
    }

    /// Moves a node from one parent to another. If this would close a circle, it stays where it
    /// is, and the answer is `false`.
    fn relink(&mut self, node: FolderNo, from: Option<FolderNo>, to: FolderNo) -> bool {
        if from == Some(to) {
            return true;
        }
        self.cut(node);
        let is_circle = self.root(to) == node;
        if let Some(parent) = if is_circle { from } else { Some(to) } {
            self.link(node, parent);
        }
        !is_circle
    }

    /// The top of the tree with this node.
    fn root(&mut self, node: FolderNo) -> FolderNo {
        self.expose(node);
        let mut top = node;
        while let Some(above) = self.node(top).sides[ABOVE] {
            top = above;
            self.count_step();
        }
        // If the way was long, it will be shorter the next time.
        self.splay(top);
        top
    }

    /// Puts a node that has no parent into another tree.
    fn link(&mut self, node: FolderNo, parent: FolderNo) {
        self.expose(node);
        self.expose(parent);
        self.node(node).up = Some(parent);
    }

    /// Takes a node away from its parent, if it has one.
    fn cut(&mut self, node: FolderNo) {
        self.expose(node);
        if let Some(above) = self.node(node).sides[ABOVE].take() {
            self.node(above).up = None;
        }
    }

    /// Makes one path from the top of the tree to this node, which becomes the root of the search
    /// tree. The nodes below it are in other paths then.
    fn expose(&mut self, node: FolderNo) {
        let mut below = None;
        let mut next = Some(node);
        while let Some(end) = next {
            self.splay(end);
            self.node(end).sides[BELOW] = below;
            below = next;
            next = self.node(end).up;
            self.count_step();
        }
        self.splay(node);
    }

    /// Makes this node the root of its search tree.
    fn splay(&mut self, node: FolderNo) {
        while let Some((parent, side)) = self.parent(node) {
            if let Some((_, parent_side)) = self.parent(parent) {
                self.rotate(if side == parent_side { parent } else { node });
            }
            self.rotate(node);
        }
    }

    /// The parent in the search tree, and on which side of it the node is.
    fn parent(&mut self, node: FolderNo) -> Option<(FolderNo, usize)> {
        let up = self.node(node).up?;
        let sides = self.node(up).sides;
        let side = sides.iter().position(|side| *side == Some(node))?;
        Some((up, side))
    }

    /// Swaps a node with its parent in the search tree. The order of the nodes stays the same.
    fn rotate(&mut self, node: FolderNo) {
        self.count_step();
        let Some((parent, side)) = self.parent(node) else {
            return;
        };
        let above = self.parent(parent);
        let up = self.node(parent).up.replace(node);
        self.node(node).up = up;
        if let Some((above, side)) = above {
            self.node(above).sides[side] = Some(node);
        }
        let between = self.node(node).sides[1 - side].replace(parent);
        self.node(parent).sides[side] = between;
        if let Some(between) = between {
            self.node(between).up = Some(parent);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SplitMix64.
    fn random(state: &mut u64, below: u32) -> u32 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % u64::from(below)) as u32
    }

    fn forest(len: u32) -> Forest {
        let mut forest = Forest::default();
        for no in 0..len {
            assert_eq!(forest.add(), no);
        }
        forest
    }

    /// The same moves in a list of parents, where every circle is found by going up.
    #[test]
    fn forest_finds_the_same_circles() {
        const LEN: u32 = 12;
        let mut state = 1;
        let mut circles = 0;
        for _ in 0..200 {
            let mut forest = forest(LEN);
            let mut parents: [Option<FolderNo>; LEN as usize] = [None; LEN as usize];
            let top = |parents: &[Option<FolderNo>], node| {
                let up = |no: &FolderNo| parents[*no as usize];
                std::iter::successors(Some(node), up).last().unwrap()
            };
            for _ in 0..60 {
                let [node, to] = [0; 2].map(|_: u32| random(&mut state, LEN));
                let from = parents[node as usize].take();
                if random(&mut state, 8) == 0 {
                    forest.cut(node);
                } else {
                    let is_circle = top(&parents, to) == node;
                    parents[node as usize] = if is_circle { from } else { Some(to) };
                    assert_eq!(forest.relink(node, from, to), !is_circle);
                    circles += usize::from(is_circle);
                }
                for no in 0..LEN {
                    assert_eq!(forest.root(no), top(&parents, no));
                }
            }
        }
        assert!(circles > 1000, "only {circles}");
    }

    /// A single operation can take more steps, but then it makes the way shorter for the others.
    #[test]
    fn forest_steps_do_not_depend_on_depth() {
        for depth in [1000, 64_000] {
            let mut forest = forest(depth + 1);
            let bottom = depth - 1;
            let mut state = 1;
            for no in 0..bottom {
                assert!(forest.relink(no + 1, None, no));
            }
            assert!(forest.steps <= 500 * bottom as usize);
            let measure = |what: &str, count: u32, run: &mut dyn FnMut(&mut Forest, u32)| {
                // Here, the search tree is as deep as the folders.
                let mut forest = forest.clone();
                forest.steps = 0;
                for no in 0..count {
                    run(&mut forest, no);
                }
                let steps = forest.steps / count as usize;
                println!("depth {depth}, {what}: {steps} steps");
                assert!(steps <= 500, "depth {depth}, {what}: {steps} steps");
            };
            measure("root of the deepest one", 1000, &mut |forest, _| {
                assert_eq!(forest.root(bottom), 0);
            });
            measure("root of each one from the top", 1000, &mut |forest, no| {
                assert_eq!(forest.root(no), 0);
            });
            measure("root of any folder", 1000, &mut |forest, _| {
                assert_eq!(forest.root(random(&mut state, depth)), 0);
            });
            measure("up and down in turn", 1000, &mut |forest, no| {
                assert_eq!(forest.root([bottom, 1][no as usize % 2]), 0);
            });
            let mut from = None;
            measure("moves to any depth", 1000, &mut |forest, _| {
                let to = random(&mut state, depth);
                assert!(forest.relink(depth, from.replace(to), to));
            });
            measure("circles", 1000, &mut |forest, _| {
                let node = random(&mut state, bottom - 1) + 1;
                assert!(!forest.relink(node, Some(node - 1), bottom));
            });
        }
    }
}
