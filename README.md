# cbpf_assembly_rs

Zero-dependency, `no_std` classic BPF (cBPF) assembler, macro DSL, and user-space VM for Linux.

`cbpf_assembly_rs` lets you write socket filters in a type-safe Rust DSL, validate them at compile time against the Linux kernel's cBPF verifier rules, execute them in user space for testing, and attach them to real sockets via `SO_ATTACH_FILTER` — all without any C toolchain or runtime dependencies.

## Features

- **Typed instruction IR** — every cBPF instruction as a Rust enum variant; impossible opcodes are unrepresentable.
- **Kernel-faithful assembler** — two-pass compiler enforcing all kernel verifier rules: forward-only jumps, 255-instruction conditional jump range, `BPF_MAXINSNS` (4096) limit, mandatory terminal `ret`, scratch memory bounds, constant division-by-zero rejection.
- **Assembly-like macro DSL** — `cbpf!` with symbolic labels, fallthrough branches, and inline Rust constants.
- **User-space VM** — bit-exact execution semantics verified against the live Linux kernel via differential tests.
- **`no_std` + `alloc`** — runs on bare-metal targets (verified with `thumbv7em-none-eabihf`); `libc` is optional.
- **Zero `unsafe`** in the library itself.

## Quick Start

```rust
use cbpf_assembly_rs::{cbpf, Assembler, PacketMeta};

// Classic "IPv4 UDP source port 53" filter, tcpdump-style.
let code = cbpf! {
    ldh  [12];                    // EtherType
    jne  #0x0800, drop;           // not IPv4 -> drop
    ldb  [23];                    // IP protocol
    jne  #17, drop;               // not UDP -> drop
    ldx  4 * ([14] & 0xf);        // X = IP header length
    ldh  [x + 14];                // UDP source port
    jeq  #53, accept, drop;

accept:
    ret #0xffff;                  // accept whole packet
drop:
    ret #0;
};

let prog = Assembler::compile(&code).expect("valid filter");

// Execute in user space against a test packet:
let verdict = prog.execute(&packet_bytes, &PacketMeta::default())?;
```

### Attaching to a real socket (`libc` feature)

```toml
[dependencies]
cbpf_assembly_rs = { version = "0.1", features = ["libc"] }
```

```rust
let raw = prog.to_libc_filters();
let fprog = libc::sock_fprog {
    len: raw.len() as u16,
    filter: raw.as_ptr() as *mut _,
};
// setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, ...)
```

## The `cbpf!` DSL

| Syntax | Meaning |
| :--- | :--- |
| `ld/ldh/ldb [off];` | Absolute packet load (word/half/byte) |
| `ld/ldh/ldb [x + off];` | Indirect packet load |
| `ld / ldx #imm;` `#CONST;` `#(expr);` | Immediate load, incl. Rust constants/expressions |
| `ld #protocol / #pkt_type / #ifindex / #mark / #vlan_tci / #vlan_present / #len;` | Ancillary `sk_buff` metadata |
| `ldx 4 * ([off] & 0xf);` | IPv4 IHL computation (`BPF_MSH`) |
| `ld/ldx/st/stx M[i];` | Scratch memory `M[0..15]` |
| `add/sub/and/or/lsh/rsh #(k);` or `x;` `neg;` | ALU ops on accumulator `A` |
| `tax;` / `txa;` | Register transfers |
| `label:` / `ja label;` | Labels and unconditional jumps |
| `jeq/jne/jgt/jge/jset #k, tlabel;` or `#k, tlabel, flabel;` | Conditional branches, optional fallthrough |
| `ret #k;` / `ret a;` | Return constant / accumulator |

## Error handling

Assembly failures are reported as detailed `AssembleError` variants (duplicate/undefined labels, backward jumps, jumps spanning more than 255 instructions, out-of-range scratch indices, constant division by zero). VM execution failures use `VmError`. Both implement `core::error::Error` and are usable in `no_std` contexts.

## Testing

Run the full verification suite:

```sh
./run-tests.sh
```

This covers:

- unit tests and macro-DSL coverage tests (`cargo test`)
- **kernel differential tests** — the same program is attached to a real UDP socket and executed in the user-space VM; verdicts must match (uses `unshare -Urn` when available)
- property-based tests comparing VM execution against the kernel over randomly generated valid programs
- bare-metal `no_std` compile check (`thumbv7em-none-eabihf`)
- cross-builds for musl targets (OpenWrt-style)

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full system design: domain model, component diagrams, data flow, kernel trust boundaries, and architectural invariants.

## License

Licensed under either of [MIT](https://opensource.org/licenses/MIT) or [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) at your option.
