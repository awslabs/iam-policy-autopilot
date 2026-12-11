//! Intermediate types produced by the shell extractors and consumed by
//! [`ShellLanguageExtractor::match_calls`](super::ShellLanguageExtractor).

use crate::extraction::framework::IrExtend;
use crate::extraction::Parameter;
use crate::Location;

/// One AWS CLI invocation, e.g. `aws s3api get-object --bucket b --key k out`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Invocation {
    pub(crate) expr: String,
    pub(crate) location: Location,
    /// First command word, e.g. `s3api`.
    pub(crate) service: String,
    /// Second command word, e.g. `get-object`. `None` for `aws configure`.
    pub(crate) operation: Option<String>,
    /// The waiter name of a `wait` command, e.g. `instance-running`.
    pub(crate) subcommand: Option<String>,
    /// Set when the command is run through a variable (`$AWS s3 ls`).
    pub(crate) variable: Option<String>,
    pub(crate) parameters: Vec<Parameter>,
}

/// A variable assigned the AWS CLI executable, e.g. `AWS="aws --profile dev"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AwsVariable {
    pub(crate) name: String,
    pub(crate) location: Location,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnanalyzedReason {
    /// The service or operation is not a literal word (`aws "$SERVICE" ...`).
    DynamicCommand,
    /// Code in a language this extractor does not read (`python -c ...`).
    ForeignInterpreter,
    /// Inline scripts nested deeper than [`super::MAX_INLINE_DEPTH`].
    NestingTooDeep,
}

/// Something that may call AWS but that the extractor could not analyze.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unanalyzed {
    pub(crate) reason: UnanalyzedReason,
    pub(crate) expr: String,
    pub(crate) location: Location,
}

#[derive(Debug, Default)]
pub(crate) struct ExtractionResult {
    pub(crate) invocations: Vec<Invocation>,
    pub(crate) aws_variables: Vec<AwsVariable>,
    pub(crate) unanalyzed: Vec<Unanalyzed>,
}

impl ExtractionResult {
    /// Move every location from snippet coordinates to the coordinates of the file the
    /// snippet is embedded in. `origin` is the 1-based position of the snippet's first character.
    pub(crate) fn rebase(&mut self, origin: (usize, usize)) {
        let locations = self
            .invocations
            .iter_mut()
            .map(|i| &mut i.location)
            .chain(self.aws_variables.iter_mut().map(|v| &mut v.location))
            .chain(self.unanalyzed.iter_mut().map(|u| &mut u.location));
        for location in locations {
            for position in [&mut location.start_position, &mut location.end_position] {
                if position.0 == 1 {
                    position.1 += origin.1 - 1;
                }
                position.0 += origin.0 - 1;
            }
        }
    }
}

impl IrExtend for ExtractionResult {
    fn extend_from(&mut self, other: Self) {
        self.invocations.extend(other.invocations);
        self.aws_variables.extend(other.aws_variables);
        self.unanalyzed.extend(other.unanalyzed);
    }
}
