//! Intermediate types produced by the shell extractors and consumed by
//! [`ShellLanguageExtractor::match_calls`](super::ShellLanguageExtractor).

use crate::extraction::framework::IrExtend;
use crate::extraction::{Parameter, UnanalyzedSource};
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
    pub(crate) parameters: Vec<Parameter>,
}

/// A variable assignment, e.g. `AWS="aws --profile dev"` or `CMD=(aws s3 ls)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Assignment {
    pub(crate) name: String,
    /// When the AWS CLI is assigned: the value as shell source, without the outer
    /// quotes or parentheses. `None` for any other value.
    pub(crate) aws_value: Option<String>,
    pub(crate) location: Location,
}

/// A command run through a variable, e.g. `$AWS s3 ls`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VariableCommand {
    pub(crate) variable: String,
    /// The source text after the command name, e.g. `s3 ls`.
    pub(crate) arguments: String,
    pub(crate) location: Location,
}

#[derive(Debug, Default)]
pub(crate) struct ExtractionResult {
    pub(crate) invocations: Vec<Invocation>,
    /// Commands that may run the AWS CLI through an unrecognized command.
    pub(crate) indirect_commands: Vec<Invocation>,
    pub(crate) assignments: Vec<Assignment>,
    pub(crate) variable_commands: Vec<VariableCommand>,
    pub(crate) unanalyzed: Vec<UnanalyzedSource>,
    /// Bytes of inline script re-parsed for this file so far, at every nesting depth.
    pub(crate) inline_bytes: usize,
    pub(crate) inline_limit_reported: bool,
}

impl ExtractionResult {
    /// Move every location from snippet coordinates to the coordinates of the file the
    /// snippet is embedded in. `origin` is the 1-based position of the snippet's first character.
    pub(crate) fn rebase(&mut self, origin: (usize, usize)) {
        let locations = self
            .invocations
            .iter_mut()
            .map(|i| &mut i.location)
            .chain(self.indirect_commands.iter_mut().map(|i| &mut i.location))
            .chain(self.assignments.iter_mut().map(|v| &mut v.location))
            .chain(self.variable_commands.iter_mut().map(|c| &mut c.location))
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
        self.indirect_commands.extend(other.indirect_commands);
        self.assignments.extend(other.assignments);
        self.variable_commands.extend(other.variable_commands);
        self.unanalyzed.extend(other.unanalyzed);
        self.inline_bytes += other.inline_bytes;
        self.inline_limit_reported |= other.inline_limit_reported;
    }
}
