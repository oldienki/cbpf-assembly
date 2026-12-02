use proptest::prelude::*;

use cbpf_assembly_rs::{
    AluOp, Assembler, Cond, Instruction, PacketMeta, Program, Size, SockFilter, Src, Target,
};

fn arb_size() -> impl Strategy<Value = Size> {
    prop_oneof![Just(Size::Word), Just(Size::Half), Just(Size::Byte)]
}

fn arb_src() -> impl Strategy<Value = Src> {
    prop_oneof![any::<u32>().prop_map(Src::K), Just(Src::X)]
}

fn arb_alu_op() -> impl Strategy<Value = AluOp> {
    prop_oneof![
        Just(AluOp::Add),
        Just(AluOp::Sub),
        Just(AluOp::Mul),
        Just(AluOp::Div),
        Just(AluOp::Or),
        Just(AluOp::And),
        Just(AluOp::Lsh),
        Just(AluOp::Rsh),
        Just(AluOp::Mod),
        Just(AluOp::Xor),
    ]
}

fn arb_cond() -> impl Strategy<Value = Cond> {
    prop_oneof![
        Just(Cond::Eq),
        Just(Cond::Gt),
        Just(Cond::Ge),
        Just(Cond::Set),
    ]
}

/// Generates a guaranteed-valid acyclic cBPF program with forward-only labels.
fn arb_valid_program() -> impl Strategy<Value = Program> {
    (prop::collection::vec(0u8..12, 1..=48), any::<u32>(), 0u32..128)
        .prop_map(|(kinds, rand_k, offset)| {
            let len = kinds.len();
            let labels: Vec<String> = (0..=len).map(|i| format!("L{i}")).collect();
            let mut insns: Vec<Instruction<'_>> = Vec::with_capacity(len * 2 + 2);

            for (i, kind) in kinds.iter().take(len).enumerate() {
                insns.push(Instruction::Label(&labels[i]));
                let next_lbl = &labels[i + 1];
                let slot = (i as u8) % 16;

                match kind % 11 {
                    0 => insns.push(Instruction::LdAbs {
                        size: Size::Byte,
                        offset: offset % 64,
                    }),
                    1 => insns.push(Instruction::LdInd {
                        size: Size::Half,
                        offset: offset % 32,
                    }),
                    2 => insns.push(Instruction::LdImm(rand_k)),
                    3 => insns.push(Instruction::LdxImm(rand_k % 32)),
                    4 => insns.push(Instruction::LdLen),
                    5 => insns.push(Instruction::LdxMsh { offset: offset % 16 }),
                    6 => {
                        insns.push(Instruction::St(slot));
                        insns.push(Instruction::LdMem(slot));
                    }
                    7 => insns.push(Instruction::Alu {
                        op: AluOp::Add,
                        src: Src::X,
                    }),
                    8 => insns.push(Instruction::Tax),
                    9 => insns.push(Instruction::Ja(next_lbl)),
                    _ => insns.push(Instruction::Jmp {
                        cond: Cond::Ge,
                        src: Src::K(rand_k % 64),
                        jt: Target::Label(next_lbl),
                        jf: Target::Next,
                    }),
                }
            }

            insns.push(Instruction::Label(&labels[len]));
            insns.push(Instruction::RetK(1500));
            Assembler::compile(&insns).expect("generated program must always compile")
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn assembled_programs_never_panic_on_arbitrary_packets(
        prog in arb_valid_program(),
        pkt in prop::collection::vec(any::<u8>(), 0..=256),
    ) {
        let res = prog.execute(&pkt, &PacketMeta::default());
        prop_assert!(res.is_ok());

        #[cfg(all(feature = "libc", target_os = "linux"))]
        if std::env::var_os("CBPF_KERNEL_DIFF").is_some() {
            use std::net::UdpSocket;
            use std::os::fd::AsRawFd;
            use std::time::Duration;

            let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
            rx.set_read_timeout(Some(Duration::from_millis(10))).unwrap();

            let mut raw = prog.to_libc_filters();
            let fprog = libc::sock_fprog {
                len: raw.len() as u16,
                filter: raw.as_mut_ptr(),
            };
            let rc = unsafe {
                libc::setsockopt(
                    rx.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ATTACH_FILTER,
                    &fprog as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
                )
            };
            prop_assert_eq!(rc, 0, "kernel verifier rejected assembled program");

            if !pkt.is_empty() {
                let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
                tx.send_to(&pkt, rx.local_addr().unwrap()).unwrap();
                let mut buf = [0u8; 2048];
                let k_len = rx.recv(&mut buf).map(|n| n as u32).unwrap_or(0);
                let vm_len = res.unwrap().min(pkt.len() as u32);
                prop_assert_eq!(k_len, vm_len);
            }
        }
    }

    #[test]
    fn raw_vm_never_panics_on_corrupt_bytecode(
        raw in prop::collection::vec((any::<u16>(), any::<u8>(), any::<u8>(), any::<u32>()), 1..=32),
        pkt in prop::collection::vec(any::<u8>(), 0..=64),
    ) {
        // Ensure every jump moves forward so the test terminates deterministically
        let filters: Vec<SockFilter> = raw
            .into_iter()
            .enumerate()
            .map(|(idx, (code, jt, jf, k))| {
                let is_jmp = (code & 0x07) == 0x05;
                SockFilter {
                    code,
                    jt: if is_jmp { jt % 4 } else { jt },
                    jf: if is_jmp { jf % 4 } else { jf },
                    k: if is_jmp && (code & 0xf0) == 0x00 { idx as u32 % 3 } else { k },
                }
            })
            .collect();

        let prog = Program::from_raw(filters);
        let _ = prog.execute(&pkt, &PacketMeta::default());
    }

    #[test]
    fn single_instruction_combinations_assemble_cleanly(
        size in arb_size(),
        src in arb_src(),
        alu in arb_alu_op(),
        cond in arb_cond(),
        offset in 0u32..128,
        slot in 0u8..16,
    ) {
        // Avoid static division by zero in `Src::K(0)`
        let safe_src = match (alu, src) {
            (AluOp::Div | AluOp::Mod, Src::K(0)) => Src::K(1),
            _ => src,
        };

        let prog = Assembler::compile(&[
            Instruction::LdAbs { size, offset },
            Instruction::St(slot),
            Instruction::LdxMem(slot),
            Instruction::Alu { op: alu, src: safe_src },
            Instruction::Jmp {
                cond,
                src,
                jt: Target::Next,
                jf: Target::Label("end"),
            },
            Instruction::Label("end"),
            Instruction::RetA,
        ]);
        prop_assert!(prog.is_ok());
    }
}
