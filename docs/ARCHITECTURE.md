<!-- Generated: 2026-12-02 | Base commit: uncommitted (working tree) -->

# Project Architecture: cbpf_assembly_rs

## 1. Overview & Domain Model

`cbpf_assembly_rs` is a zero-dependency, `no_std` classic BPF (cBPF) toolchain for Linux, delivered as a single library crate. It provides three layers of functionality:

- **Typed intermediate representation** of the classic BPF instruction set (`Instruction`, `Size`, `Src`, `AluOp`, `Cond`, `Target`, `Ancillary`).
- **Two-pass assembler** that compiles typed IR into validated kernel-compatible bytecode (`Vec<SockFilter>`), enforcing the Linux kernel's cBPF verifier rules (forward-only jumps, 255-instruction jump range, `BPF_MAXINSNS` limit, mandatory terminal `ret`).
- **User-space VM** that executes assembled programs against packet byte slices with Linux kernel semantics (out-of-bounds reads return 0/drop, division by zero returns 0).
- **`cbpf!` declarative macro DSL** offering assembly-like syntax with symbolic labels, fallthrough branches, and inline Rust constants.

Key use cases: building socket filters for `SO_ATTACH_FILTER` without C dependencies, offline testing of filter logic in user space, and embedded/`no_std` environments.

```mermaid
classDiagram
    class SockFilter {
        <<repr(C)>>
        +u16 code
        +u8 jt
        +u8 jf
        +u32 k
    }
    class Instruction~'a~ {
        <<enum>>
        Label(&'a str)
        LdAbs / LdInd / LdAncillary
        LdImm / LdxImm / LdLen
        LdxMsh / LdMem / St / Stx
        Alu / Neg / Tax / Txa
        Ja / Jmp / RetK / RetA
    }
    class Program {
        -Vec~SockFilter~ insns
        +as_slice() &[SockFilter]
        +execute(packet, meta) u32
        +to_libc_filters()* Vec~sock_filter~
    }
    class Assembler {
        <<static>>
        +compile(&[Instruction]) Result~Program, AssembleError~
    }
    class PacketMeta {
        +u16 protocol
        +u32 pkt_type, ifindex, mark
        +u32 queue, hatype, rxhash, cpu
        +Option~u16~ vlan_tci
    }
    class AssembleError~'a~ {
        <<enum>>
        EmptyProgram, ProgramTooLong
        MissingReturn, DuplicateLabel
        UndefinedLabel, BackwardJump
        JumpTooFar, InvalidScratchIndex
        DivisionByZero
    }
    class VmError {
        <<enum>>
        EmptyProgram, UnexpectedEndOfProgram
        InvalidOpcode, InvalidScratchIndex
    }

    Assembler ..> Instruction : consumes IR
    Assembler ..> Program : produces
    Assembler ..> AssembleError : rejects with
    Program *-- SockFilter : contains
    Program ..> PacketMeta : reads during execution
    Program ..> VmError : execution errors
    Instruction ..> SockFilter : assembles into one-to-one

    note for Program "to_libc_filters requires the libc feature"
```

## 2. Component Architecture

Single crate, flat module structure, no workspace members, no build script, no procedural macros.

| Module | Responsibility | Visibility |
| :--- | :--- | :--- |
| `src/lib.rs` | Crate root: `#![no_std]`, re-exports public API, defines `SockFilter` (`#[repr(C)]`) | Public façade |
| `src/isa.rs` | Pure data definitions: cBPF instruction set constants and typed IR enums | Public, zero logic |
| `src/assembler.rs` | Two-pass assembler + kernel verifier rule validation; `opcodes` module (BPF_* bit flags) | `Assembler`/`Program` public, `opcodes` crate-private |
| `src/vm.rs` | User-space interpreter: `Program::execute()`, `PacketMeta` ancillary emulation | Public via `impl Program` |
| `src/error.rs` | Error enums implementing `core::error::Error` | Public |
| `src/macro_dsl.rs` | `cbpf!` / `cbpf_inner!` tt-muncher macro generating `[Instruction; N]` arrays | Public macro |

```mermaid
flowchart TD
    USER[User code] --> MACRO[cbpf! macro DSL<br/>macro_dsl.rs]
    USER -->|manual construction| IR[Instruction IR<br/>isa.rs]
    MACRO -->|expands to array of| IR
    IR --> ASM[Assembler::compile<br/>assembler.rs]
    ASM -->|pass 1: label table + validation| ASM
    ASM -->|pass 2: emit + resolve jumps| PROG[Program<br/>Vec&lt;SockFilter&gt;]
    PROG --> VM[Program::execute<br/>vm.rs]
    META[PacketMeta] --> VM
    PKT[Packet bytes] --> VM
    VM --> RET[u32 verdict<br/>0 = drop / snaplen = accept]
    PROG -->|feature libc| KERN[libc::sock_filter<br/>SO_ATTACH_FILTER]
    ERR[AssembleError / VmError<br/>error.rs] -.-> ASM
    ERR -.-> VM
```

**Feature matrix:**

| Feature | Dependencies | Effect |
| :--- | :--- | :--- |
| *(default)* | none | Pure `no_std` + `alloc` assembler/VM |
| `libc` | `libc` (optional, `default-features = false`) | `From<SockFilter> for libc::sock_filter`, `Program::to_libc_filters()` |

Dev-only dependency: `proptest` (std-enabled) for property-based tests.

## 3. External Integrations & Trust Boundaries

The library has no I/O of its own: no network clients, no file access, no syscalls. Integration happens at two boundaries, both consumer-driven:

- **Kernel boundary (outbound):** assembled `SockFilter` bytecode is handed to the Linux kernel via `setsockopt(SO_ATTACH_FILTER)` by *consumer code* (as demonstrated in `tests/kernel_diff.rs`). The `libc` feature only provides the type conversion, not the syscall.
- **Input boundary (inbound):** untrusted packet bytes (`&[u8]`) and simulated `sk_buff` metadata (`PacketMeta`) enter `Program::execute()`. All packet reads are bounds-checked; out-of-bounds access is a defined drop semantic, never a panic.

```mermaid
C4Context
    Person(dev, "Consumer", "Rust application filtering sockets")
    System_Ext(kernel, "Linux kernel", "cBPF verifier + socket filter runtime")
    Container(lib, "cbpf_assembly_rs", "Rust, no_std + alloc", "Assembler, macro DSL, user-space VM")
    Rel(dev, lib, "Builds filters with cbpf! / Instruction IR")
    Rel(lib, kernel, "Emits validated bytecode for SO_ATTACH_FILTER")
    Rel(dev, lib, "Executes filters in user space against test packets")
```

Trust boundary notes:

- **No `unsafe` code in the library itself.** The only `unsafe` block in the repo is the `setsockopt` call in `tests/kernel_diff.rs`.
- The assembler enforces kernel verifier invariants at compile time, so kernel rejection (`EINVAL`) is designed to be impossible for successfully assembled programs.
- Serialization format at the kernel boundary: raw binary `struct sock_filter` layout (`#[repr(C)]`, u16/u8/u8/u32) — no JSON/serde anywhere.

## 4. Data Flow, Concurrency & State Management

The crate is entirely single-threaded, synchronous, and stateless between calls — there is no global state, no shared memory, no channels, and no async. Every public type is trivially `Send + Sync` (all data is `Copy` or owned `Vec`).

Execution state lifecycle within one `Program::execute()` call:

```mermaid
stateDiagram-v2
    [*] --> Init : execute(packet, meta)
    Init --> Running : A=0, X=0, M[0..15]=0, pc=0
    Running --> Running : load / alu / misc / forward jump
    Running --> Accepted : ret K / ret A\nreturns Ok(value)
    Running --> DroppedByOOB : out-of-bounds packet read\nreturns Ok(0)
    Running --> DroppedByDiv0 : div/mod by zero (X operand)\nreturns Ok(0)
    Running --> Failed : invalid opcode / scratch index\nreturns Err(VmError)
    Running --> Failed : pc runs past end without ret\nErr(UnexpectedEndOfProgram)
    Accepted --> [*]
    DroppedByOOB --> [*]
    DroppedByDiv0 --> [*]
    Failed --> [*]
```

Key data-flow invariants:

- `Instruction<'a>` borrows label names — zero-copy IR with lifetimes tied to source strings (macro path uses `stringify!` on `'static` idents).
- Labels are pseudo-instructions: they occupy no `pc` slot and emit no bytecode. Jump offsets are resolved as relative forward deltas (`target_pc - cur_pc - 1`).
- VM scratch memory `M[0..15]` is a fixed `[u32; 16]` array on the stack, fresh per execution.

## 5. Key Sequence Diagrams

End-to-end filter construction, assembly, and verification:

```mermaid
sequenceDiagram
    participant U as User code
    participant M as cbpf! macro
    participant A as Assembler
    participant V as VM (execute)
    participant K as Linux kernel

    U->>M: cbpf! { ldh [12]; jeq #0x800, accept; ... }
    M-->>U: [Instruction<'static>; N] (zero runtime cost)
    U->>A: Assembler::compile(&insns)
    A->>A: Pass 1: build label table, check non-empty / length / terminal ret
    A->>A: Pass 2: emit SockFilter per insn, resolve forward jump offsets
    alt validation failure
        A-->>U: Err(AssembleError) — backward jump, div-by-zero const, etc.
    else success
        A-->>U: Ok(Program)
    end
    U->>V: prog.execute(packet, &meta)
    V-->>U: Ok(snaplen) accept / Ok(0) drop / Err(VmError)
    opt libc feature + Linux
        U->>K: setsockopt(fd, SO_ATTACH_FILTER, prog.to_libc_filters())
        K-->>U: kernel verifier accepts (guaranteed by assembler invariants)
    end
```

Differential test scenario (`tests/kernel_diff.rs`): the same program is attached to a real UDP socket in the kernel and executed in the user-space VM; verdicts are compared for equality on real loopback datagrams.

## 6. Architectural Invariants

| Invariant | Level | Verification Mechanism | Status |
| :--- | :--- | :--- | :--- |
| No backward jumps (cBPF verifier rule) | Compile-time (assemble-time) | `assembler.rs` unit test `rejects_invalid_programs` | Enforced |
| Conditional jump range ≤ 255 | Compile-time | `rejects_conditional_jump_over_255_instructions` | Enforced |
| Program ends with `ret`, ≤ 4096 insns, non-empty | Compile-time | `rejects_invalid_programs` | Enforced |
| Scratch index < 16 | Compile-time | `rejects_invalid_programs` (`InvalidScratchIndex`) | Enforced |
| Constant div/mod by zero rejected | Compile-time | `rejects_invalid_programs` (`DivisionByZero`) | Enforced |
| VM is bit-exact with Linux kernel verdicts | Test | `tests/kernel_diff.rs` (real `SO_ATTACH_FILTER` + loopback UDP), `proptest_vm` with `CBPF_KERNEL_DIFF=1` | Enforced |
| Golden bytecode matches tcpdump-style output | Test | `matches_expected_bytecode_for_ipv4_udp_sport_53` | Enforced |
| `no_std` compatibility (no std leakage) | Compile-time | `cargo check --target thumbv7em-none-eabihf` in `run-tests.sh` | Enforced |
| No `unsafe` in library code | Lint/review | No `unsafe` blocks exist in `src/` | Enforced |
| Zero runtime dependencies | Compile-time | `Cargo.toml` — `libc` optional only | Enforced |

## 7. Architectural Debt & Bottlenecks

- **[Linear label lookup]**: `lookup_label` (`src/assembler.rs:230`) and duplicate-label detection (`src/assembler.rs:95`) are O(n²) in the number of labels. Bounded in practice by `BPF_MAXINSNS = 4096`, so worst case ~16M comparisons — acceptable for a compile-time-only path, but a `HashMap` (or sorted vec) would scale better if the limit ever grows. No `std` means `alloc::collections::BTreeMap` is the natural replacement.
- **[Macro DSL coverage gaps]**: `cbpf!` does not cover every IR instruction — `mul`, `div`, `mod`, `xor` ALU ops, `jgt/jge/jset` with `x` source, and several `jne` forms are missing rules (`src/macro_dsl.rs`). Programs needing them must drop to manual `Instruction` construction. Covered partially by `tests/macro_coverage.rs`.
- **[PacketMeta ancillary subset]**: the VM emulates 10 of 16 `SKF_AD_*` ancillary fields (`src/vm.rs:21`); `NlAttr`, `NlAttrNest`, `AluXorX`, `PayOffset`, `Random`, `VlanTpid` are unimplemented and silently fall through to packet reads, diverging from kernel behavior if used. Kernel-diff tests only exercise the implemented subset.
- **[`Program::from_raw` bypasses validation]** (`src/assembler.rs:48`): intentional escape hatch for feeding hand-written bytecode to the VM, but it can construct programs violating every assembler invariant. Documented as such; no miscompilation risk since `execute` is memory-safe regardless.
- **[`u8` truncation in VM scratch errors]** (`src/vm.rs:74`): `insn.k as u8` can truncate the raw `u32` index in error messages for raw programs with `k > 255`; cosmetic only.
