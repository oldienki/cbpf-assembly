#![cfg(all(feature = "libc", target_os = "linux"))]

use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::time::Duration;

use cbpf_assembly_rs::{cbpf, Assembler, PacketMeta, Program};

fn attach_filter(sock: &UdpSocket, prog: &Program) -> std::io::Result<()> {
    let mut raw = prog.to_libc_filters();
    let fprog = libc::sock_fprog {
        len: raw.len() as u16,
        filter: raw.as_mut_ptr(),
    };
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &fprog as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn assert_matches_kernel(prog: &Program, payload: &[u8]) {
    let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx socket");
    rx.set_read_timeout(Some(Duration::from_millis(25)))
        .expect("set read timeout");
    attach_filter(&rx, prog).expect("kernel verifier rejected valid cBPF bytecode");

    let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx socket");
    tx.send_to(payload, rx.local_addr().unwrap())
        .expect("send test datagram");

    let mut kernel_buf = [0u8; 2048];
    let kernel_verdict = match rx.recv(&mut kernel_buf) {
        Ok(n) => n as u32,
        Err(e)
        if e.kind() == std::io::ErrorKind::WouldBlock
            || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                0
            }
        Err(e) => panic!("unexpected recv error: {e}"),
    };

    let vm_raw = prog
        .execute(payload, &PacketMeta::default())
        .expect("VM execution failed");
    let vm_verdict = vm_raw.min(payload.len() as u32);

    assert_eq!(
        kernel_verdict, vm_verdict,
        "verdict mismatch: kernel={kernel_verdict}, vm={vm_verdict}, payload={payload:02x?}"
    );
}

#[test]
fn diff_ipv4_options_and_indirect_port_match() {
    // Emulates inspecting an inner IPv4+UDP header embedded at offset 0 of the UDP payload
    let code = cbpf! {
        ldb  [9];
        jne  #17, drop;
        ldx  4 * ([0] & 0xf);
        ldh  [x + 0];
        jeq  #53, accept, drop;
    accept:
        ret  #1500;
    drop:
        ret  #0;
    };
    let prog = Assembler::compile(&code).unwrap();

    // Case 1: Standard IPv4 header (IHL=5 -> 20 bytes) + sport=53
    let mut std_hdr = vec![0u8; 32];
    std_hdr[0] = 0x45;
    std_hdr[9] = 17;
    std_hdr[20..22].copy_from_slice(&53u16.to_be_bytes());
    assert_matches_kernel(&prog, &std_hdr);

    // Case 2: IPv4 header with IP Options (IHL=7 -> 28 bytes) + sport=53
    let mut opt_hdr = vec![0u8; 40];
    opt_hdr[0] = 0x47;
    opt_hdr[9] = 17;
    opt_hdr[28..30].copy_from_slice(&53u16.to_be_bytes());
    assert_matches_kernel(&prog, &opt_hdr);

    // Case 3: Wrong port -> drop
    opt_hdr[28..30].copy_from_slice(&5353u16.to_be_bytes());
    assert_matches_kernel(&prog, &opt_hdr);

    // Case 4: Truncated frame where [x + 0] reads out-of-bounds -> must safely drop (0)
    assert_matches_kernel(&prog, &opt_hdr[..24]);
}

#[test]
fn diff_division_by_zero_in_register_x() {
    let code = cbpf! {
        ldb  [0];
        tax;
        ld   #100;
        // Divide by X; if payload[0] == 0, both kernel and VM must drop (return 0)
        // Note: div x is encoded via Instruction::Alu directly
        ret  #0;
    };
    let _ = code;

    use cbpf_assembly_rs::{AluOp, Instruction::*, Size, Src};
    let prog = Assembler::compile(&[
        LdAbs { size: Size::Byte, offset: 0 },
        Tax,
        LdImm(100),
        Alu { op: AluOp::Div, src: Src::X },
        RetA,
    ])
        .unwrap();

    assert_matches_kernel(&prog, &[0x00, 0x01]); // X == 0 -> drop (0)
    assert_matches_kernel(&prog, &[0x05, 0x01]); // 100 / 5 = 20 -> truncated to payload len (2)
}

#[test]
fn diff_dynamic_return_accumulator_truncation() {
    let code = cbpf! {
        ldb  [0];
        ret  a;
    };
    let prog = Assembler::compile(&code).unwrap();

    let payload = [4u8, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    // payload[0] == 4 -> kernel truncates 6-byte datagram to 4 bytes
    assert_matches_kernel(&prog, &payload);
}
