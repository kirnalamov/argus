//! How much each program has moved, per minute and per half hour.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::{HALF_HOUR, HALVES, MINUTE};

/// Less than this in half an hour is not worth a line of its own in the file.
const SMALL: u64 = 100_000;

/// Bytes by the number of the program in the list. Number 0 stands for everything that
/// has no name.
type Shares = BTreeMap<usize, u64>;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Programs {
    /// The first one is number 1.
    paths: Vec<PathBuf>,
    minutes: BTreeMap<u64, Shares>,
    halves: BTreeMap<u64, Shares>,
}

impl Programs {
    pub fn add(&mut self, now: u64, program: Option<&Path>, bytes: u64) {
        let number = program.map_or(0, |path| self.number_of(path));
        for (map, length) in [(&mut self.minutes, MINUTE), (&mut self.halves, HALF_HOUR)] {
            let shares = map.entry(now / length).or_default();
            *shares.entry(number).or_default() += bytes;
        }
    }

    fn number_of(&mut self, path: &Path) -> usize {
        let known = self.paths.iter().position(|known| known == path);
        1 + known.unwrap_or_else(|| {
            self.paths.push(path.to_owned());
            self.paths.len() - 1
        })
    }

    pub fn forget(&mut self, now: u64) {
        let oldest = (now / MINUTE).saturating_sub(61);
        self.minutes.retain(|minute, _| *minute >= oldest);
        let oldest = (now / HALF_HOUR).saturating_sub(HALVES);
        self.halves.retain(|half, _| *half >= oldest);
    }

    pub fn minute(&self, minute: u64) -> Vec<(Option<&Path>, u64)> {
        self.named(self.minutes.range(minute..=minute))
    }

    /// The sums of the half hours that start in this time.
    pub fn between(&self, start: u64, end: u64) -> Vec<(Option<&Path>, u64)> {
        let range = start.div_ceil(HALF_HOUR)..end.div_ceil(HALF_HOUR);
        if range.is_empty() {
            return Vec::new();
        }
        self.named(self.halves.range(range))
    }

    fn named<'a>(
        &self,
        buckets: impl Iterator<Item = (&'a u64, &'a Shares)>,
    ) -> Vec<(Option<&Path>, u64)> {
        let mut sum = Shares::new();
        for (number, bytes) in buckets.flat_map(|(_, shares)| shares) {
            *sum.entry(*number).or_default() += bytes;
        }
        sum.into_iter()
            .map(|(number, bytes)| (self.path(number), bytes))
            .collect()
    }

    fn path(&self, number: usize) -> Option<&Path> {
        self.paths.get(number.checked_sub(1)?).map(PathBuf::as_path)
    }

    /// The programs first, then the half hours. Nothing but paths and sums.
    pub fn write(&self) -> String {
        // Only programs that are still needed, with new numbers.
        let mut numbers: BTreeMap<usize, usize> = BTreeMap::new();
        let mut text = String::new();
        let mut lines = String::new();
        for (half, shares) in &self.halves {
            let mut rest = 0;
            for (number, bytes) in shares {
                let Some(path) = self.path(*number).filter(|_| *bytes >= SMALL) else {
                    rest += bytes;
                    continue;
                };
                let next = numbers.len() + 1;
                let number = *numbers.entry(*number).or_insert_with(|| {
                    text += &format!("program {}\n", path.display());
                    next
                });
                lines += &format!("{half} {number} {bytes}\n");
            }
            if rest > 0 {
                lines += &format!("{half} 0 {rest}\n");
            }
        }
        text + &lines
    }

    /// Skips what it does not understand.
    pub fn read(text: &str) -> Self {
        let mut read = Self::default();
        for line in text.lines() {
            if let Some(path) = line.strip_prefix("program ") {
                read.paths.push(path.into());
                continue;
            }
            let numbers: Result<Vec<u64>, _> = line.split(' ').map(str::parse).collect();
            if let Ok([half, number, bytes]) = numbers.as_deref()
                && *half < 1 << 50
                && *number <= read.paths.len() as u64
                && *bytes < 1 << 50
            {
                let shares = read.halves.entry(*half).or_default();
                *shares.entry(*number as usize).or_default() += bytes;
            }
        }
        read
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_797_450_840;

    #[test]
    fn programs_are_added_up_and_survive_a_restart() {
        let (a, b) = (Path::new("/apps/a b"), Path::new("/apps/b"));
        let mut programs = Programs::default();
        programs.add(NOW, Some(a), 300_000);
        programs.add(NOW + 3, Some(a), 200_000);
        programs.add(NOW, Some(b), 70_000);
        programs.add(NOW, None, 1000);
        let minute = programs.minute(NOW / MINUTE);
        assert_eq!(
            minute,
            [(None, 1000), (Some(a), 500_000), (Some(b), 70_000)]
        );
        let start = NOW / HALF_HOUR * HALF_HOUR;
        assert_eq!(programs.between(start, start + HALF_HOUR), minute);
        assert!(programs.between(start + 1, start + HALF_HOUR).is_empty());

        // What is small loses its name, but not its bytes.
        let text = programs.write();
        let read = Programs::read(&format!("nonsense\n1 99 5\n{text}"));
        let day = read.between(start, start + HALF_HOUR);
        assert_eq!(day, [(None, 71_000), (Some(a), 500_000)]);
        assert_eq!(read.write(), text);
        programs.forget(NOW + 40 * 86_400);
        assert_eq!(programs.write(), "");
    }
}
