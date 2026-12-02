use core::fmt;

/// Errors returned while assembling and validating a cBPF program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssembleError<'a> {
    /// Program contains zero executable instructions.
    EmptyProgram,
    /// Program exceeds the Linux kernel limit (`BPF_MAXINSNS = 4096`).
    ProgramTooLong { count: usize },
    /// The final instruction in the program must be `ret`.
    MissingReturn,
    /// A symbolic label was declared more than once.
    DuplicateLabel(&'a str),
    /// A jump targets a label that was never declared.
    UndefinedLabel(&'a str),
    /// Backward jumps are forbidden by the Linux classic BPF verifier.
    BackwardJump { from: usize, to: usize, label: &'a str },
    /// Relative offset for a conditional jump exceeds `u8::MAX` (255 instructions).
    JumpTooFar { from: usize, distance: usize, label: &'a str },
    /// Scratch memory slot `M[0..15]` is outside the valid `0..=15` range.
    InvalidScratchIndex(u8),
    /// Division or modulo by a constant zero is rejected by the kernel with `EINVAL`.
    DivisionByZero { at: usize },
}

impl fmt::Display for AssembleError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyProgram => write!(f, "cBPF program cannot be empty"),
            Self::ProgramTooLong { count } => {
                write!(f, "cBPF program exceeds kernel limit of 4096 instructions ({count})")
            }
            Self::MissingReturn => write!(f, "cBPF program must end with a ret instruction"),
            Self::DuplicateLabel(lbl) => write!(f, "duplicate label: '{lbl}'"),
            Self::UndefinedLabel(lbl) => write!(f, "undefined label: '{lbl}'"),
            Self::BackwardJump { from, to, label } => {
                write!(f, "backward jump from pc={from} to pc={to} ('{label}') is forbidden in cBPF")
            }
            Self::JumpTooFar { from, distance, label } => {
                write!(
                    f,
                    "conditional jump from pc={from} to '{label}' spans {distance} instructions (max 255)"
                )
            }
            Self::InvalidScratchIndex(idx) => {
                write!(f, "scratch memory index M[{idx}] out of bounds (valid range: 0..=15)")
            }
            Self::DivisionByZero { at } => {
                write!(f, "division or modulo by constant zero at pc={at}")
            }
        }
    }
}

impl core::error::Error for AssembleError<'_> {}

/// Errors returned while executing a program in the user-space cBPF VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmError {
    /// Program is empty.
    EmptyProgram,
    /// Program counter ran past the last instruction without hitting `ret`.
    UnexpectedEndOfProgram,
    /// Encountered an unrecognized opcode while executing raw bytecode.
    InvalidOpcode(u16),
    /// Scratch memory slot `M[idx]` is outside `0..=15`.
    InvalidScratchIndex(u8),
}

impl fmt::Display for VmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyProgram => write!(f, "cannot execute empty cBPF program"),
            Self::UnexpectedEndOfProgram => write!(f, "cBPF program terminated without ret"),
            Self::InvalidOpcode(op) => write!(f, "invalid cBPF opcode: 0x{op:04x}"),
            Self::InvalidScratchIndex(idx) => write!(f, "invalid scratch slot M[{idx}]"),
        }
    }
}

impl core::error::Error for VmError {}

