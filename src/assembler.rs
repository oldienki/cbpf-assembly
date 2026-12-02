use alloc::vec::Vec;

use crate::error::AssembleError;
use crate::isa::{AluOp, BPF_MAXINSNS, BPF_MEMWORDS, Instruction, Src, Target};
use crate::SockFilter;

/// Opcode classes and mode flags from `<linux/bpf_common.h>`.
pub(crate) mod opcodes {
    pub const BPF_LD: u16 = 0x00;
    pub const BPF_LDX: u16 = 0x01;
    pub const BPF_ST: u16 = 0x02;
    pub const BPF_STX: u16 = 0x03;
    pub const BPF_ALU: u16 = 0x04;
    pub const BPF_JMP: u16 = 0x05;
    pub const BPF_RET: u16 = 0x06;
    pub const BPF_MISC: u16 = 0x07;

    pub const BPF_W: u16 = 0x00;
    pub const BPF_B: u16 = 0x10;

    pub const BPF_IMM: u16 = 0x00;
    pub const BPF_ABS: u16 = 0x20;
    pub const BPF_IND: u16 = 0x40;
    pub const BPF_MEM: u16 = 0x60;
    pub const BPF_LEN: u16 = 0x80;
    pub const BPF_MSH: u16 = 0xa0;

    pub const BPF_NEG: u16 = 0x80;

    pub const BPF_JA: u16 = 0x00;
    pub const BPF_K: u16 = 0x00;
    pub const BPF_X: u16 = 0x08;
    pub const BPF_A: u16 = 0x10;

    pub const BPF_TAX: u16 = 0x00;
    pub const BPF_TXA: u16 = 0x80;
}

/// Assembled and validated cBPF bytecode program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    insns: Vec<SockFilter>,
}

impl Program {
    /// Wraps a pre-assembled vector of raw `SockFilter` instructions without validation.
    #[inline]
    pub fn from_raw(insns: Vec<SockFilter>) -> Self {
        Self { insns }
    }

    /// Returns the assembled instructions as a slice.
    #[inline]
    pub fn as_slice(&self) -> &[SockFilter] {
        &self.insns
    }

    /// Consumes the program and returns the underlying instruction vector.
    #[inline]
    pub fn into_vec(self) -> Vec<SockFilter> {
        self.insns
    }

    /// Returns the number of executable instructions in the program.
    #[inline]
    pub fn len(&self) -> usize {
        self.insns.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.insns.is_empty()
    }

    /// Converts the program into `Vec<libc::sock_filter>` for `SO_ATTACH_FILTER`.
    #[cfg(feature = "libc")]
    pub fn to_libc_filters(&self) -> Vec<libc::sock_filter> {
        self.insns.iter().copied().map(Into::into).collect()
    }
}

/// Two-pass assembler compiling `Instruction` slices into `Program` bytecode.
pub struct Assembler;

impl Assembler {
    pub fn compile<'a>(instructions: &[Instruction<'a>]) -> Result<Program, AssembleError<'a>> {
        // Pass 1: record label positions and validate structural invariants
        let mut labels: Vec<(&'a str, usize)> = Vec::new();
        let mut pc: usize = 0;
        let mut last_was_ret = false;

        for insn in instructions {
            match insn {
                Instruction::Label(name) => {
                    if labels.iter().any(|(existing, _)| existing == name) {
                        return Err(AssembleError::DuplicateLabel(name));
                    }
                    labels.push((name, pc));
                }
                Instruction::RetK(_) | Instruction::RetA => {
                    pc += 1;
                    last_was_ret = true;
                }
                _ => {
                    pc += 1;
                    last_was_ret = false;
                }
            }
        }

        if pc == 0 {
            return Err(AssembleError::EmptyProgram);
        }
        if pc > BPF_MAXINSNS {
            return Err(AssembleError::ProgramTooLong { count: pc });
        }
        if !last_was_ret {
            return Err(AssembleError::MissingReturn);
        }

        // Pass 2: emit machine instructions and resolve relative jump offsets
        let mut out = Vec::with_capacity(pc);
        let mut cur_pc: usize = 0;

        for insn in instructions {
            let filter = match *insn {
                Instruction::Label(_) => continue,

                Instruction::LdAbs { size, offset } => {
                    SockFilter::stmt(opcodes::BPF_LD | (size as u16) | opcodes::BPF_ABS, offset)
                }
                Instruction::LdInd { size, offset } => {
                    SockFilter::stmt(opcodes::BPF_LD | (size as u16) | opcodes::BPF_IND, offset)
                }
                Instruction::LdAncillary(anc) => {
                    SockFilter::stmt(opcodes::BPF_LD | opcodes::BPF_W | opcodes::BPF_ABS, anc.raw_offset())
                }
                Instruction::LdImm(k) => SockFilter::stmt(opcodes::BPF_LD | opcodes::BPF_IMM, k),
                Instruction::LdxImm(k) => SockFilter::stmt(opcodes::BPF_LDX | opcodes::BPF_IMM, k),
                Instruction::LdLen => {
                    SockFilter::stmt(opcodes::BPF_LD | opcodes::BPF_W | opcodes::BPF_LEN, 0)
                }
                Instruction::LdxLen => {
                    SockFilter::stmt(opcodes::BPF_LDX | opcodes::BPF_W | opcodes::BPF_LEN, 0)
                }
                Instruction::LdxMsh { offset } => {
                    SockFilter::stmt(opcodes::BPF_LDX | opcodes::BPF_B | opcodes::BPF_MSH, offset)
                }
                Instruction::LdMem(idx) => {
                    check_mem(idx)?;
                    SockFilter::stmt(opcodes::BPF_LD | opcodes::BPF_MEM, idx as u32)
                }
                Instruction::LdxMem(idx) => {
                    check_mem(idx)?;
                    SockFilter::stmt(opcodes::BPF_LDX | opcodes::BPF_MEM, idx as u32)
                }
                Instruction::St(idx) => {
                    check_mem(idx)?;
                    SockFilter::stmt(opcodes::BPF_ST, idx as u32)
                }
                Instruction::Stx(idx) => {
                    check_mem(idx)?;
                    SockFilter::stmt(opcodes::BPF_STX, idx as u32)
                }

                Instruction::Alu { op, src } => match src {
                    Src::K(k) => {
                        if matches!(op, AluOp::Div | AluOp::Mod) && k == 0 {
                            return Err(AssembleError::DivisionByZero { at: cur_pc });
                        }
                        SockFilter::stmt(opcodes::BPF_ALU | (op as u16) | opcodes::BPF_K, k)
                    }
                    Src::X => SockFilter::stmt(opcodes::BPF_ALU | (op as u16) | opcodes::BPF_X, 0),
                },
                Instruction::Neg => SockFilter::stmt(opcodes::BPF_ALU | opcodes::BPF_NEG, 0),

                Instruction::Tax => SockFilter::stmt(opcodes::BPF_MISC | opcodes::BPF_TAX, 0),
                Instruction::Txa => SockFilter::stmt(opcodes::BPF_MISC | opcodes::BPF_TXA, 0),

                Instruction::Ja(label) => {
                    let target_pc = lookup_label(&labels, label)?;
                    if target_pc <= cur_pc {
                        return Err(AssembleError::BackwardJump {
                            from: cur_pc,
                            to: target_pc,
                            label,
                        });
                    }
                    let delta = (target_pc - cur_pc - 1) as u32;
                    SockFilter::stmt(opcodes::BPF_JMP | opcodes::BPF_JA, delta)
                }

                Instruction::Jmp { cond, src, jt, jf } => {
                    let jt_off = resolve_cond_target(&labels, cur_pc, jt)?;
                    let jf_off = resolve_cond_target(&labels, cur_pc, jf)?;
                    let (src_flag, k) = match src {
                        Src::K(k) => (opcodes::BPF_K, k),
                        Src::X => (opcodes::BPF_X, 0),
                    };
                    SockFilter {
                        code: opcodes::BPF_JMP | (cond as u16) | src_flag,
                        jt: jt_off,
                        jf: jf_off,
                        k,
                    }
                }

                Instruction::RetK(k) => SockFilter::stmt(opcodes::BPF_RET | opcodes::BPF_K, k),
                Instruction::RetA => SockFilter::stmt(opcodes::BPF_RET | opcodes::BPF_A, 0),
            };

            out.push(filter);
            cur_pc += 1;
        }

        Ok(Program { insns: out })
    }
}

#[inline]
fn check_mem<'a>(idx: u8) -> Result<(), AssembleError<'a>> {
    if (idx as usize) >= BPF_MEMWORDS {
        Err(AssembleError::InvalidScratchIndex(idx))
    } else {
        Ok(())
    }
}

#[inline]
fn lookup_label<'a>(labels: &[(&'a str, usize)], name: &'a str) -> Result<usize, AssembleError<'a>> {
    labels
        .iter()
        .find_map(|&(lbl, pos)| if lbl == name { Some(pos) } else { None })
        .ok_or(AssembleError::UndefinedLabel(name))
}

fn resolve_cond_target<'a>(
    labels: &[(&'a str, usize)],
    cur_pc: usize,
    target: Target<'a>,
) -> Result<u8, AssembleError<'a>> {
    match target {
        Target::Next => Ok(0),
        Target::Label(label) => {
            let target_pc = lookup_label(labels, label)?;
            if target_pc <= cur_pc {
                return Err(AssembleError::BackwardJump {
                    from: cur_pc,
                    to: target_pc,
                    label,
                });
            }
            let distance = target_pc - cur_pc - 1;
            u8::try_from(distance).map_err(|_| AssembleError::JumpTooFar {
                from: cur_pc,
                distance,
                label,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isa::{Cond, Size};

    #[test]
    fn matches_expected_bytecode_for_ipv4_udp_sport_53() {
        let prog = Assembler::compile(&[
            Instruction::LdAbs { size: Size::Half, offset: 12 }, // [0]
            Instruction::Jmp {
                cond: Cond::Eq,
                src: Src::K(0x0800),
                jt: Target::Next,
                jf: Target::Label("drop"), // [1] -> target [8], jf = 8 - 1 - 1 = 6
            },
            Instruction::LdAbs { size: Size::Byte, offset: 23 }, // [2]
            Instruction::Jmp {
                cond: Cond::Eq,
                src: Src::K(17),
                jt: Target::Next,
                jf: Target::Label("drop"), // [3] -> target [8], jf = 8 - 3 - 1 = 4
            },
            Instruction::LdxMsh { offset: 14 },                    // [4]
            Instruction::LdInd { size: Size::Half, offset: 14 },   // [5]
            Instruction::Jmp {
                cond: Cond::Eq,
                src: Src::K(53),
                jt: Target::Next,
                jf: Target::Label("drop"), // [6] -> target [8], jf = 8 - 6 - 1 = 1
            },
            Instruction::RetK(262_144),                            // [7]
            Instruction::Label("drop"),
            Instruction::RetK(0),                                  // [8]
        ])
            .unwrap();

        let expected = [
            SockFilter { code: 0x28, jt: 0, jf: 0, k: 0x0c },
            SockFilter { code: 0x15, jt: 0, jf: 6, k: 0x0800 },
            SockFilter { code: 0x30, jt: 0, jf: 0, k: 0x17 },
            SockFilter { code: 0x15, jt: 0, jf: 4, k: 0x11 },
            SockFilter { code: 0xb1, jt: 0, jf: 0, k: 0x0e },
            SockFilter { code: 0x48, jt: 0, jf: 0, k: 0x0e },
            SockFilter { code: 0x15, jt: 0, jf: 1, k: 0x35 },
            SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x0004_0000 },
            SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x00 },
        ];

        assert_eq!(prog.as_slice(), &expected);
    }

    #[test]
    fn rejects_invalid_programs() {
        assert_eq!(Assembler::compile(&[]), Err(AssembleError::EmptyProgram));

        assert_eq!(
            Assembler::compile(&[Instruction::LdImm(1)]),
            Err(AssembleError::MissingReturn)
        );

        assert_eq!(
            Assembler::compile(&[
                Instruction::Label("a"),
                Instruction::Label("a"),
                Instruction::RetK(0),
            ]),
            Err(AssembleError::DuplicateLabel("a"))
        );

        assert_eq!(
            Assembler::compile(&[
                Instruction::Ja("missing"),
                Instruction::RetK(0),
            ]),
            Err(AssembleError::UndefinedLabel("missing"))
        );

        // `Label("loop")` does not increment `pc`, so `Ja("loop")` sits at `pc = 0`
        assert_eq!(
            Assembler::compile(&[
                Instruction::Label("loop"),
                Instruction::Ja("loop"),
                Instruction::RetK(0),
            ]),
            Err(AssembleError::BackwardJump {
                from: 0,
                to: 0,
                label: "loop"
            })
        );

        assert_eq!(
            Assembler::compile(&[
                Instruction::Alu { op: AluOp::Div, src: Src::K(0) },
                Instruction::RetA,
            ]),
            Err(AssembleError::DivisionByZero { at: 0 })
        );

        assert_eq!(
            Assembler::compile(&[
                Instruction::St(16),
                Instruction::RetK(0),
            ]),
            Err(AssembleError::InvalidScratchIndex(16))
        );
    }

    #[test]
    fn rejects_conditional_jump_over_255_instructions() {
        let mut insns = alloc::vec![Instruction::Jmp {
            cond: Cond::Eq,
            src: Src::K(1),
            jt: Target::Label("far"),
            jf: Target::Next,
        }];
        for _ in 0..256 {
            insns.push(Instruction::Tax);
        }
        insns.push(Instruction::Label("far"));
        insns.push(Instruction::RetK(0));

        assert_eq!(
            Assembler::compile(&insns),
            Err(AssembleError::JumpTooFar {
                from: 0,
                distance: 256,
                label: "far",
            })
        );
    }
}
