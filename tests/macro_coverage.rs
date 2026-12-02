use cbpf_assembly_rs::{cbpf, Assembler, PacketMeta};

#[test]
fn covers_all_load_and_ancillary_mnemonics() {
    const IMM_CONST: u32 = 0x1234;
    let dynamic_val: u32 = 0x5678;

    let code = cbpf! {
        // Immediate loads
        ld   #IMM_CONST;
        jne  #0x1234, fail;
        ld   #(dynamic_val + 2);
        jne  #0x567a, fail;

        ldx  #16;
        txa;
        jne  #16, fail;
        ldx  #(4 * 4);
        txa;
        jne  #16, fail;

        // Packet length
        ld   #len;
        jne  #8, fail;
        ldx  #len;
        txa;
        jne  #8, fail;

        // Ancillary metadata
        ld   #protocol;
        jne  #0x0800, fail;
        ld   #pkt_type;
        jne  #4, fail;
        ld   #ifindex;
        jne  #7, fail;
        ld   #mark;
        jne  #0xdead, fail;
        ld   #vlan_tci;
        jne  #100, fail;
        ld   #vlan_present;
        jne  #1, fail;

        // Absolute packet loads (word, half, byte)
        ld   [0];
        jne  #0x1122_3344, fail;
        ldh  [4];
        jne  #0x5566, fail;
        ldb  [6];
        jne  #0x77, fail;

        // Indirect packet loads `[x + offset]`
        ldx  #2;
        ld   [x + 2];
        jne  #0x5566_7788, fail;
        ldh  [x + 2];
        jne  #0x5566, fail;
        ldb  [x + 5];
        jne  #0x88, fail;

        ret  #1;
    fail:
        ret  #0;
    };

    let prog = Assembler::compile(&code).expect("macro program must assemble");
    let pkt = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let meta = PacketMeta {
        protocol: 0x0800,
        pkt_type: 4,
        ifindex: 7,
        mark: 0xdead,
        vlan_tci: Some(100),
        ..Default::default()
    };

    assert_eq!(prog.execute(&pkt, &meta), Ok(1));
}

#[test]
fn covers_all_alu_scratch_and_branch_mnemonics() {
    let shift_by: u32 = 2;

    let code = cbpf! {
        ld   #10;
        add  #5;          // A = 15
        add  #(2 + 3);    // A = 20
        ldx  #4;
        add  x;           // A = 24
        sub  #4;          // A = 20
        sub  #(1 + 1);    // A = 18
        sub  x;           // A = 14
        or   #0x01;       // A = 15
        or   #(0x10);     // A = 31
        ldx  #0x20;
        or   x;           // A = 63
        and  #0x3f;       // A = 63
        and  #(0x0f);     // A = 15
        ldx  #0x07;
        and  x;           // A = 7
        lsh  #1;          // A = 14
        lsh  #(shift_by); // A = 56
        rsh  #2;          // A = 14
        rsh  #(1);        // A = 7

        // Scratch memory round-trip
        st   M[0];
        ldx  #99;
        stx  M[15];
        ld   #0;
        ldx  #0;
        ld   M[0];
        ldx  M[15];
        add  x;           // A = 7 + 99 = 106

        // Conditional branches (both 2-target and fallthrough forms)
        jgt  #100, gt_ok, fail;
    gt_ok:
        jgt  #200, fail;
        jge  #106, ge_ok, fail;
    ge_ok:
        jge  #107, fail;
        jset #0x02, set_ok, fail;
    set_ok:
        jset #0x01, fail;
        ldx  #106;
        jeq  x, eq_x_ok, fail;
    eq_x_ok:
        ja   done;

    fail:
        ret  #0;
    done:
        ret  a;
    };

    let prog = Assembler::compile(&code).expect("alu & branch test must assemble");
    assert_eq!(prog.execute(&[], &PacketMeta::default()), Ok(106));
}

#[test]
fn covers_neg_and_ipv4_msh_in_macro() {
    let code = cbpf! {
        ld   #5;
        neg;              // A = -5 (0xffff_fffb)
        add  #10;         // A = 5
        st   M[3];

        ldx  4 * ([0] & 0xf);
        txa;              // IHL=6 -> X = 24
        ldx  M[3];
        add  x;           // A = 29
        ret  a;
    };

    let prog = Assembler::compile(&code).unwrap();
    let pkt = [0x46u8; 24]; // IPv4 version=4, IHL=6 (24 bytes)
    assert_eq!(prog.execute(&pkt, &PacketMeta::default()), Ok(29));
}
