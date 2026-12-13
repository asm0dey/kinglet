//! A window's tiled layout: a binary tree of splits whose leaves are blocks (panes).

use serde::{Deserialize, Serialize};

pub type BlockId = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dir {
    Left,
    Right,
    Up,
    Down,
}

impl Dir {
    pub fn parse(s: &str) -> Option<Dir> {
        match s {
            "left" => Some(Dir::Left),
            "right" => Some(Dir::Right),
            "up" => Some(Dir::Up),
            "down" => Some(Dir::Down),
            _ => None,
        }
    }
    fn horizontal(self) -> bool {
        matches!(self, Dir::Left | Dir::Right)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Node {
    Leaf(BlockId),
    /// `horizontal`: children side by side (a | b); otherwise stacked (a over b).
    Split { horizontal: bool, ratio: f32, a: Box<Node>, b: Box<Node> },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    pub fn center(&self) -> (f32, f32) {
        (self.x + self.w / 2.0, self.y + self.h / 2.0)
    }
}

impl Node {
    pub fn leaves(&self, out: &mut Vec<BlockId>) {
        match self {
            Node::Leaf(id) => out.push(*id),
            Node::Split { a, b, .. } => {
                a.leaves(out);
                b.leaves(out);
            }
        }
    }

    pub fn contains(&self, id: BlockId) -> bool {
        let mut v = Vec::new();
        self.leaves(&mut v);
        v.contains(&id)
    }

    /// Places `new` beside `target` on side `dir`.
    pub fn split(&mut self, target: BlockId, new: BlockId, dir: Dir) -> bool {
        match self {
            Node::Leaf(id) if *id == target => {
                let old = Box::new(Node::Leaf(target));
                let nb = Box::new(Node::Leaf(new));
                let (a, b) = if matches!(dir, Dir::Left | Dir::Up) { (nb, old) } else { (old, nb) };
                *self = Node::Split { horizontal: dir.horizontal(), ratio: 0.5, a, b };
                true
            }
            Node::Leaf(_) => false,
            Node::Split { a, b, .. } => a.split(target, new, dir) || b.split(target, new, dir),
        }
    }

    /// Removes a leaf; its sibling takes the parent's place. Returns false for the root leaf.
    pub fn remove(&mut self, target: BlockId) -> bool {
        if let Node::Split { a, b, .. } = self {
            if matches!(**a, Node::Leaf(id) if id == target) {
                *self = (**b).clone();
                return true;
            }
            if matches!(**b, Node::Leaf(id) if id == target) {
                *self = (**a).clone();
                return true;
            }
            return a.remove(target) || b.remove(target);
        }
        false
    }

    pub fn balance(&mut self) {
        if let Node::Split { ratio, a, b, horizontal } = self {
            let h = *horizontal;
            let na = a.count_along(h) as f32;
            let nb = b.count_along(h) as f32;
            *ratio = na / (na + nb);
            a.balance();
            b.balance();
        }
    }

    fn count_along(&self, horizontal: bool) -> usize {
        match self {
            Node::Leaf(_) => 1,
            Node::Split { horizontal: h, a, b, .. } if *h == horizontal => a.count_along(horizontal) + b.count_along(horizontal),
            Node::Split { a, b, .. } => a.count_along(horizontal).max(b.count_along(horizontal)),
        }
    }

    pub fn swap(&mut self, x: BlockId, y: BlockId) {
        match self {
            Node::Leaf(id) if *id == x => *id = y,
            Node::Leaf(id) if *id == y => *id = x,
            Node::Leaf(_) => {}
            Node::Split { a, b, .. } => {
                a.swap(x, y);
                b.swap(x, y);
            }
        }
    }

    /// Grows or shrinks `target` toward `dir` by `amount` (fraction of the enclosing split).
    /// Returns the path to the split it changed (as `set_ratio` takes it).
    pub fn resize(&mut self, target: BlockId, dir: Dir, amount: f32) -> Option<Vec<bool>> {
        // Find the deepest split along dir's axis that contains target.
        fn go(n: &mut Node, target: BlockId, dir: Dir, amount: f32, path: &mut Vec<bool>) -> bool {
            let Node::Split { horizontal, ratio, a, b } = n else { return false };
            let in_b = if a.contains(target) {
                false
            } else if b.contains(target) {
                true
            } else {
                return false;
            };
            path.push(in_b);
            if go(if in_b { b } else { a }, target, dir, amount, path) {
                return true;
            }
            path.pop();
            if *horizontal == dir.horizontal() {
                let delta = if matches!(dir, Dir::Right | Dir::Down) { amount } else { -amount };
                *ratio = (*ratio + delta).clamp(0.1, 0.9);
                return true;
            }
            false
        }
        let mut path = Vec::new();
        go(self, target, dir, amount, &mut path).then_some(path)
    }

    /// The split at `path`: whether it's side by side, the blocks on each side of its border
    /// (last of the first part, first of the second) and its ratio.
    pub fn split_at(&self, path: &[bool]) -> Option<(bool, BlockId, BlockId, f32)> {
        match (self, path.split_first()) {
            (Node::Split { horizontal, ratio, a, b }, None) => {
                let (mut la, mut lb) = (Vec::new(), Vec::new());
                a.leaves(&mut la);
                b.leaves(&mut lb);
                Some((*horizontal, *la.last()?, *lb.first()?, *ratio))
            }
            (Node::Split { a, b, .. }, Some((first, rest))) => if *first { b.split_at(rest) } else { a.split_at(rest) },
            _ => None,
        }
    }

    /// Lays out every leaf inside `r` with a gap between siblings.
    pub fn rects(&self, r: Rect, gap: f32, out: &mut Vec<(BlockId, Rect)>) {
        match self {
            Node::Leaf(id) => out.push((*id, r)),
            Node::Split { horizontal, ratio, a, b } => {
                if *horizontal {
                    let wa = (r.w - gap) * ratio;
                    a.rects(Rect { w: wa, ..r }, gap, out);
                    b.rects(Rect { x: r.x + wa + gap, w: r.w - wa - gap, ..r }, gap, out);
                } else {
                    let ha = (r.h - gap) * ratio;
                    a.rects(Rect { h: ha, ..r }, gap, out);
                    b.rects(Rect { y: r.y + ha + gap, h: r.h - ha - gap, ..r }, gap, out);
                }
            }
        }
    }

    /// Splits whose divider can be dragged: (path, divider rect, horizontal, parent rect).
    pub fn dividers(&self, r: Rect, gap: f32, path: Vec<bool>, out: &mut Vec<(Vec<bool>, Rect, bool, Rect)>) {
        if let Node::Split { horizontal, ratio, a, b } = self {
            if *horizontal {
                let wa = (r.w - gap) * ratio;
                out.push((path.clone(), Rect { x: r.x + wa, w: gap, ..r }, true, r));
                let mut pa = path.clone();
                pa.push(false);
                a.dividers(Rect { w: wa, ..r }, gap, pa, out);
                let mut pb = path;
                pb.push(true);
                b.dividers(Rect { x: r.x + wa + gap, w: r.w - wa - gap, ..r }, gap, pb, out);
            } else {
                let ha = (r.h - gap) * ratio;
                out.push((path.clone(), Rect { y: r.y + ha, h: gap, ..r }, false, r));
                let mut pa = path.clone();
                pa.push(false);
                a.dividers(Rect { h: ha, ..r }, gap, pa, out);
                let mut pb = path;
                pb.push(true);
                b.dividers(Rect { y: r.y + ha + gap, h: r.h - ha - gap, ..r }, gap, pb, out);
            }
        }
    }

    pub fn set_ratio(&mut self, path: &[bool], value: f32) {
        match (self, path.split_first()) {
            (Node::Split { ratio, .. }, None) => *ratio = value.clamp(0.08, 0.92),
            (Node::Split { a, b, .. }, Some((first, rest))) => {
                if *first { b.set_ratio(rest, value) } else { a.set_ratio(rest, value) }
            }
            _ => {}
        }
    }
}

/// The neighbour of `from` in direction `dir`, judged by laid-out rectangles.
pub fn neighbor(rects: &[(BlockId, Rect)], from: BlockId, dir: Dir) -> Option<BlockId> {
    let (_, fr) = rects.iter().find(|(id, _)| *id == from)?;
    let (fx, fy) = fr.center();
    rects
        .iter()
        .filter(|(id, _)| *id != from)
        .filter(|(_, r)| match dir {
            Dir::Left => r.x + r.w <= fr.x + 1.0,
            Dir::Right => r.x >= fr.x + fr.w - 1.0,
            Dir::Up => r.y + r.h <= fr.y + 1.0,
            Dir::Down => r.y >= fr.y + fr.h - 1.0,
        })
        .min_by(|(_, a), (_, b)| {
            let d = |r: &Rect| {
                let (x, y) = r.center();
                let (along, across) = if dir.horizontal() { ((x - fx).abs(), (y - fy).abs()) } else { ((y - fy).abs(), (x - fx).abs()) };
                along + across * 2.0
            };
            d(a).total_cmp(&d(b))
        })
        .map(|(id, _)| *id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_remove_neighbor() {
        let mut n = Node::Leaf(1);
        assert!(n.split(1, 2, Dir::Right));
        assert!(n.split(2, 3, Dir::Down));
        let mut v = Vec::new();
        n.leaves(&mut v);
        assert_eq!(v, vec![1, 2, 3]);
        let mut rects = Vec::new();
        n.rects(Rect { x: 0.0, y: 0.0, w: 100.0, h: 100.0 }, 0.0, &mut rects);
        assert_eq!(neighbor(&rects, 1, Dir::Right), Some(2));
        assert_eq!(neighbor(&rects, 2, Dir::Down), Some(3));
        assert_eq!(neighbor(&rects, 3, Dir::Left), Some(1));
        assert_eq!(neighbor(&rects, 1, Dir::Left), None);
        assert!(n.remove(2));
        let mut v = Vec::new();
        n.leaves(&mut v);
        assert_eq!(v, vec![1, 3]);
        n.balance();
        assert!(!Node::Leaf(1).remove(1));
    }
}

#[cfg(test)]
mod split_tests {
    use super::*;

    #[test]
    fn resize_reports_the_split_it_changed() {
        // 1 | (2 over 3)
        let mut n = Node::Split { horizontal: true, ratio: 0.5, a: Box::new(Node::Leaf(1)), b: Box::new(Node::Split { horizontal: false, ratio: 0.5, a: Box::new(Node::Leaf(2)), b: Box::new(Node::Leaf(3)) }) };
        let p = n.resize(3, Dir::Up, 0.1).unwrap();
        assert_eq!(p, vec![true]);
        let (h, before, after, r) = n.split_at(&p).unwrap();
        assert!(!h && before == 2 && after == 3 && (r - 0.4).abs() < 1e-6);
        let p = n.resize(2, Dir::Left, 0.1).unwrap();
        assert!(p.is_empty());
        assert_eq!(n.split_at(&p).map(|x| (x.0, x.1, x.2)), Some((true, 1, 2)));
    }
}
