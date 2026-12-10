//! Random choice and shuffling for slices and iterators.
//!
//! `choose` / `choose_mut` pick the same element as rand 0.10 for the same
//! seeded generator. `shuffle`, `partial_shuffle`, `sample` and
//! `IteratorRandom::choose` are unbiased (Fisher-Yates / reservoir
//! sampling) but use simpler algorithms than rand, so seeded results differ.

use crate::{Rng, RngExt};
use std::ops::{Index, IndexMut};

/// Random access to indexable collections.
pub trait IndexedRandom: Index<usize> {
    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn choose<R: Rng + ?Sized>(&self, rng: &mut R) -> Option<&Self::Output> {
        if self.is_empty() {
            None
        } else {
            Some(&self[rng.random_range(..self.len())])
        }
    }

    /// `amount` distinct elements in random order (all of them if fewer).
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R, amount: usize) -> std::vec::IntoIter<&Self::Output> {
        let n = self.len();
        let k = amount.min(n);
        let mut idx: Vec<usize> = (0..n).collect();
        for i in 0..k {
            let j = rng.random_range(i..n);
            idx.swap(i, j);
        }
        idx.truncate(k);
        idx.into_iter().map(|i| &self[i]).collect::<Vec<_>>().into_iter()
    }

    /// Old name of [`IndexedRandom::sample`].
    fn choose_multiple<R: Rng + ?Sized>(&self, rng: &mut R, amount: usize) -> std::vec::IntoIter<&Self::Output> {
        self.sample(rng, amount)
    }
}

impl<T> IndexedRandom for [T] {
    fn len(&self) -> usize {
        <[T]>::len(self)
    }
}

impl<T> IndexedRandom for Vec<T> {
    fn len(&self) -> usize {
        Vec::len(self)
    }
}

impl<T, const N: usize> IndexedRandom for [T; N] {
    fn len(&self) -> usize {
        N
    }
}

/// Mutable random access.
pub trait IndexedMutRandom: IndexedRandom + IndexMut<usize> {
    fn choose_mut<R: Rng + ?Sized>(&mut self, rng: &mut R) -> Option<&mut Self::Output> {
        if self.is_empty() {
            None
        } else {
            let i = rng.random_range(..self.len());
            Some(&mut self[i])
        }
    }
}

impl<IR: IndexedRandom + IndexMut<usize> + ?Sized> IndexedMutRandom for IR {}

/// Shuffling.
pub trait SliceRandom {
    type Item;
    fn shuffle<R: Rng + ?Sized>(&mut self, rng: &mut R);
    /// Move `amount` random elements to the end; returns (chosen, rest).
    fn partial_shuffle<R: Rng + ?Sized>(&mut self, rng: &mut R, amount: usize) -> (&mut [Self::Item], &mut [Self::Item]);
}

impl<T> SliceRandom for [T] {
    type Item = T;

    fn shuffle<R: Rng + ?Sized>(&mut self, rng: &mut R) {
        let n = self.len();
        if n <= 1 {
            return;
        }
        let _ = self.partial_shuffle(rng, n);
    }

    fn partial_shuffle<R: Rng + ?Sized>(&mut self, rng: &mut R, amount: usize) -> (&mut [T], &mut [T]) {
        let len = self.len();
        let start = len.saturating_sub(amount);
        // Durstenfeld: position i takes a uniform pick from 0..=i.
        for i in (start..len).rev() {
            let j = rng.random_range(..=i);
            self.swap(i, j);
        }
        let (rest, chosen) = self.split_at_mut(start);
        (chosen, rest)
    }
}

impl<T> SliceRandom for Vec<T> {
    type Item = T;
    fn shuffle<R: Rng + ?Sized>(&mut self, rng: &mut R) {
        self.as_mut_slice().shuffle(rng)
    }
    fn partial_shuffle<R: Rng + ?Sized>(&mut self, rng: &mut R, amount: usize) -> (&mut [T], &mut [T]) {
        self.as_mut_slice().partial_shuffle(rng, amount)
    }
}

/// Random choice from iterators (reservoir sampling).
pub trait IteratorRandom: Iterator + Sized {
    fn choose<R: Rng + ?Sized>(self, rng: &mut R) -> Option<Self::Item> {
        let mut chosen = None;
        for (i, item) in self.enumerate() {
            if i == 0 || rng.random_range(..=i) == 0 {
                chosen = Some(item);
            }
        }
        chosen
    }

    fn choose_stable<R: Rng + ?Sized>(self, rng: &mut R) -> Option<Self::Item> {
        self.choose(rng)
    }

    /// Up to `amount` items, each subset equally likely.
    fn sample<R: Rng + ?Sized>(self, rng: &mut R, amount: usize) -> Vec<Self::Item> {
        let mut out: Vec<Self::Item> = Vec::with_capacity(amount);
        for (i, item) in self.enumerate() {
            if i < amount {
                out.push(item);
            } else {
                let j = rng.random_range(..=i);
                if j < amount {
                    out[j] = item;
                }
            }
        }
        out
    }
}

impl<I: Iterator + Sized> IteratorRandom for I {}
