/// Declarative cBPF assembly macro supporting symbolic labels, fallthrough branches,
/// and inline Rust constants/expressions (`#CONST` or `#(expr)`).
#[macro_export]
macro_rules! cbpf {
    ($($tokens:tt)*) => {{
        $crate::cbpf_inner!(@acc [] $($tokens)*)
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! cbpf_inner {
    // Termination case: emit static instruction array
    (@acc [$($out:expr),*]) => {
        [$($out),*]
    };

    // Symbolic label: `label:`
    (@acc [$($out:expr),*] $lbl:ident : $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Label(stringify!($lbl))] $($rest)*)
    };

    // Linux ancillary metadata & packet length
    (@acc [$($out:expr),*] ld #protocol ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdAncillary($crate::Ancillary::Protocol)] $($rest)*)
    };
    (@acc [$($out:expr),*] ld #pkt_type ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdAncillary($crate::Ancillary::PktType)] $($rest)*)
    };
    (@acc [$($out:expr),*] ld #ifindex ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdAncillary($crate::Ancillary::IfIndex)] $($rest)*)
    };
    (@acc [$($out:expr),*] ld #mark ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdAncillary($crate::Ancillary::Mark)] $($rest)*)
    };
    (@acc [$($out:expr),*] ld #vlan_tci ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdAncillary($crate::Ancillary::VlanTag)] $($rest)*)
    };
    (@acc [$($out:expr),*] ld #vlan_present ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdAncillary($crate::Ancillary::VlanTagPresent)] $($rest)*)
    };
    (@acc [$($out:expr),*] ld #len ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdLen] $($rest)*)
    };
    (@acc [$($out:expr),*] ldx #len ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdxLen] $($rest)*)
    };

    // Immediate loads into A / X
    (@acc [$($out:expr),*] ld #($val:expr) ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdImm($val)] $($rest)*)
    };
    (@acc [$($out:expr),*] ld #$val:tt ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdImm($val)] $($rest)*)
    };
    (@acc [$($out:expr),*] ldx #($val:expr) ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdxImm($val)] $($rest)*)
    };
    (@acc [$($out:expr),*] ldx #$val:tt ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdxImm($val)] $($rest)*)
    };

    // Indirect packet loads `[x + off]`
    (@acc [$($out:expr),*] ld [x + $off:expr] ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdInd { size: $crate::Size::Word, offset: $off }] $($rest)*)
    };
    (@acc [$($out:expr),*] ldh [x + $off:expr] ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdInd { size: $crate::Size::Half, offset: $off }] $($rest)*)
    };
    (@acc [$($out:expr),*] ldb [x + $off:expr] ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdInd { size: $crate::Size::Byte, offset: $off }] $($rest)*)
    };

    // Absolute packet loads `[off]`
    (@acc [$($out:expr),*] ld [$off:expr] ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdAbs { size: $crate::Size::Word, offset: $off }] $($rest)*)
    };
    (@acc [$($out:expr),*] ldh [$off:expr] ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdAbs { size: $crate::Size::Half, offset: $off }] $($rest)*)
    };
    (@acc [$($out:expr),*] ldb [$off:expr] ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdAbs { size: $crate::Size::Byte, offset: $off }] $($rest)*)
    };

    // IPv4 IHL calculation: `ldx 4 * ([14] & 0xf);`
    (@acc [$($out:expr),*] ldx 4 * ([$off:expr] & 0xf) ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdxMsh { offset: $off }] $($rest)*)
    };

    // Scratch memory `M[0..15]`
    (@acc [$($out:expr),*] ld M[$idx:expr] ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdMem($idx)] $($rest)*)
    };
    (@acc [$($out:expr),*] ldx M[$idx:expr] ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::LdxMem($idx)] $($rest)*)
    };
    (@acc [$($out:expr),*] st M[$idx:expr] ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::St($idx)] $($rest)*)
    };
    (@acc [$($out:expr),*] stx M[$idx:expr] ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Stx($idx)] $($rest)*)
    };

    // ALU operations on accumulator A
    (@acc [$($out:expr),*] add #($val:expr) ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Add, src: $crate::Src::K($val) }] $($rest)*)
    };
    (@acc [$($out:expr),*] add #$val:tt ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Add, src: $crate::Src::K($val) }] $($rest)*)
    };
    (@acc [$($out:expr),*] add x ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Add, src: $crate::Src::X }] $($rest)*)
    };
    (@acc [$($out:expr),*] sub #($val:expr) ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Sub, src: $crate::Src::K($val) }] $($rest)*)
    };
    (@acc [$($out:expr),*] sub #$val:tt ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Sub, src: $crate::Src::K($val) }] $($rest)*)
    };
    (@acc [$($out:expr),*] sub x ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Sub, src: $crate::Src::X }] $($rest)*)
    };
    (@acc [$($out:expr),*] and #($val:expr) ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::And, src: $crate::Src::K($val) }] $($rest)*)
    };
    (@acc [$($out:expr),*] and #$val:tt ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::And, src: $crate::Src::K($val) }] $($rest)*)
    };
    (@acc [$($out:expr),*] and x ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::And, src: $crate::Src::X }] $($rest)*)
    };
    (@acc [$($out:expr),*] or #($val:expr) ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Or, src: $crate::Src::K($val) }] $($rest)*)
    };
    (@acc [$($out:expr),*] or #$val:tt ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Or, src: $crate::Src::K($val) }] $($rest)*)
    };
    (@acc [$($out:expr),*] or x ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Or, src: $crate::Src::X }] $($rest)*)
    };
    (@acc [$($out:expr),*] lsh #($val:expr) ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Lsh, src: $crate::Src::K($val) }] $($rest)*)
    };
    (@acc [$($out:expr),*] lsh #$val:tt ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Lsh, src: $crate::Src::K($val) }] $($rest)*)
    };
    (@acc [$($out:expr),*] rsh #($val:expr) ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Rsh, src: $crate::Src::K($val) }] $($rest)*)
    };
    (@acc [$($out:expr),*] rsh #$val:tt ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Alu { op: $crate::AluOp::Rsh, src: $crate::Src::K($val) }] $($rest)*)
    };
    (@acc [$($out:expr),*] neg ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Neg] $($rest)*)
    };

    // Register transfers between A and X
    (@acc [$($out:expr),*] tax ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Tax] $($rest)*)
    };
    (@acc [$($out:expr),*] txa ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Txa] $($rest)*)
    };

    // Unconditional jump `ja`
    (@acc [$($out:expr),*] ja $lbl:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Ja(stringify!($lbl))] $($rest)*)
    };

    // Conditional branches `jeq` / `jne` / `jgt` / `jge` / `jset` (explicit 2-target and fallthrough forms)
    (@acc [$($out:expr),*] jeq #($val:expr) , $jt:ident , $jf:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Eq,
            src: $crate::Src::K($val),
            jt: $crate::Target::Label(stringify!($jt)),
            jf: $crate::Target::Label(stringify!($jf)),
        }] $($rest)*)
    };
    (@acc [$($out:expr),*] jeq #$val:tt , $jt:ident , $jf:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Eq,
            src: $crate::Src::K($val),
            jt: $crate::Target::Label(stringify!($jt)),
            jf: $crate::Target::Label(stringify!($jf)),
        }] $($rest)*)
    };
    (@acc [$($out:expr),*] jeq #($val:expr) , $jt:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Eq,
            src: $crate::Src::K($val),
            jt: $crate::Target::Label(stringify!($jt)),
            jf: $crate::Target::Next,
        }] $($rest)*)
    };
    (@acc [$($out:expr),*] jeq #$val:tt , $jt:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Eq,
            src: $crate::Src::K($val),
            jt: $crate::Target::Label(stringify!($jt)),
            jf: $crate::Target::Next,
        }] $($rest)*)
    };
    (@acc [$($out:expr),*] jeq x , $jt:ident , $jf:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Eq,
            src: $crate::Src::X,
            jt: $crate::Target::Label(stringify!($jt)),
            jf: $crate::Target::Label(stringify!($jf)),
        }] $($rest)*)
    };
    (@acc [$($out:expr),*] jne #($val:expr) , $jf:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Eq,
            src: $crate::Src::K($val),
            jt: $crate::Target::Next,
            jf: $crate::Target::Label(stringify!($jf)),
        }] $($rest)*)
    };
    (@acc [$($out:expr),*] jne #$val:tt , $jf:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Eq,
            src: $crate::Src::K($val),
            jt: $crate::Target::Next,
            jf: $crate::Target::Label(stringify!($jf)),
        }] $($rest)*)
    };
    (@acc [$($out:expr),*] jgt #$val:tt , $jt:ident , $jf:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Gt,
            src: $crate::Src::K($val),
            jt: $crate::Target::Label(stringify!($jt)),
            jf: $crate::Target::Label(stringify!($jf)),
        }] $($rest)*)
    };
    (@acc [$($out:expr),*] jgt #$val:tt , $jt:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Gt,
            src: $crate::Src::K($val),
            jt: $crate::Target::Label(stringify!($jt)),
            jf: $crate::Target::Next,
        }] $($rest)*)
    };
    (@acc [$($out:expr),*] jge #$val:tt , $jt:ident , $jf:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Ge,
            src: $crate::Src::K($val),
            jt: $crate::Target::Label(stringify!($jt)),
            jf: $crate::Target::Label(stringify!($jf)),
        }] $($rest)*)
    };
    (@acc [$($out:expr),*] jge #$val:tt , $jt:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Ge,
            src: $crate::Src::K($val),
            jt: $crate::Target::Label(stringify!($jt)),
            jf: $crate::Target::Next,
        }] $($rest)*)
    };
    (@acc [$($out:expr),*] jset #$val:tt , $jt:ident , $jf:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Set,
            src: $crate::Src::K($val),
            jt: $crate::Target::Label(stringify!($jt)),
            jf: $crate::Target::Label(stringify!($jf)),
        }] $($rest)*)
    };
    (@acc [$($out:expr),*] jset #$val:tt , $jt:ident ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::Jmp {
            cond: $crate::Cond::Set,
            src: $crate::Src::K($val),
            jt: $crate::Target::Label(stringify!($jt)),
            jf: $crate::Target::Next,
        }] $($rest)*)
    };

    // Return instructions `ret`
    (@acc [$($out:expr),*] ret #($val:expr) ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::RetK($val)] $($rest)*)
    };
    (@acc [$($out:expr),*] ret #$val:tt ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::RetK($val)] $($rest)*)
    };
    (@acc [$($out:expr),*] ret a ; $($rest:tt)*) => {
        $crate::cbpf_inner!(@acc [$($out,)* $crate::Instruction::RetA] $($rest)*)
    };
}
