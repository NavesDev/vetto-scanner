//! D5: verdicts and how they combine. Thresholds are in [`rules`].

pub mod evaluate;
pub mod rules;

use serde::{Deserialize, Serialize};

/// The four verdicts. `Ord` follows precedence: a higher value wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    NothingFound,
    Inconclusive,
    Suspicious,
    Dangerous,
}

/// CLI exit codes (specification §4).
pub mod exit_code {
    pub const NOTHING_FOUND: u8 = 0;
    pub const ERROR: u8 = 2;
    pub const SUSPICIOUS: u8 = 10;
    pub const DANGEROUS: u8 = 20;
    pub const INCONCLUSIVE: u8 = 30;
}

impl Verdict {
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::NothingFound => exit_code::NOTHING_FOUND,
            Self::Suspicious => exit_code::SUSPICIOUS,
            Self::Dangerous => exit_code::DANGEROUS,
            Self::Inconclusive => exit_code::INCONCLUSIVE,
        }
    }
}

/// Combines per-file verdicts and gaps into one verdict.
///
/// - The highest verdict wins (dangerous > suspicious > inconclusive > nothing found).
/// - Any gap means the result can be at best inconclusive: a gap never
///   becomes "nothing found".
/// - No files and no gaps is inconclusive too: nothing was checked.
pub fn combine(file_verdicts: impl IntoIterator<Item = Verdict>, has_gaps: bool) -> Verdict {
    let floor = if has_gaps {
        Verdict::Inconclusive
    } else {
        Verdict::NothingFound
    };
    let mut any = false;
    let worst = file_verdicts.into_iter().fold(floor, |acc, v| {
        any = true;
        acc.max(v)
    });
    if !any && !has_gaps {
        return Verdict::Inconclusive;
    }
    worst
}

#[cfg(test)]
mod tests {
    use super::Verdict::*;
    use super::*;

    #[test]
    fn precedence() {
        assert!(Dangerous > Suspicious);
        assert!(Suspicious > Inconclusive);
        assert!(Inconclusive > NothingFound);
    }

    #[test]
    fn highest_verdict_wins() {
        assert_eq!(
            combine([NothingFound, Suspicious, NothingFound], false),
            Suspicious
        );
        assert_eq!(combine([Suspicious, Dangerous], true), Dangerous);
    }

    #[test]
    fn a_gap_never_becomes_nothing_found() {
        assert_eq!(combine([NothingFound, NothingFound], true), Inconclusive);
        assert_eq!(combine([], true), Inconclusive);
    }

    #[test]
    fn a_gap_does_not_hide_a_worse_verdict() {
        assert_eq!(combine([Suspicious], true), Suspicious);
    }

    #[test]
    fn nothing_checked_is_inconclusive() {
        assert_eq!(combine([], false), Inconclusive);
    }

    #[test]
    fn clean_files_without_gaps() {
        assert_eq!(combine([NothingFound], false), NothingFound);
    }

    #[test]
    fn exit_codes_match_the_spec() {
        assert_eq!(NothingFound.exit_code(), 0);
        assert_eq!(Suspicious.exit_code(), 10);
        assert_eq!(Dangerous.exit_code(), 20);
        assert_eq!(Inconclusive.exit_code(), 30);
        assert_eq!(exit_code::ERROR, 2);
    }
}
