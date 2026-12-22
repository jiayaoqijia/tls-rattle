# Contributing

Issues and pull requests are welcome.

## Before you send a change

```sh
cargo fmt --all --check
cargo clippy --release --workspace --all-targets
cargo test --release --workspace
bazel build //...    # x86-64 Linux, with Rattle in ../rattle
```

The last one checks every proof, and stops at the first that fails. If the change is about
what goes over the wire, also run it against other stacks, as [tools/interop](tools/interop)
says, and write in the pull request what you ran and what came out. There is no CI here.

## Rules

- No dependencies, no `unsafe`, no axioms, no foreign code and no unproved modules. The
  claims in [SOUNDNESS.md](SOUNDNESS.md) rest on this.
- Input is hostile. It may give an error, but never a panic, and every loop has to end.
  Each list that a peer can add to needs a limit.
- The crates open no sockets, read no clocks, make no random numbers and start no threads.
- If the build refuses a change, `bazel run //crates/tls:tls.dev` (or the crate that you
  changed, with `-- --only PREFIX` for some functions) names the line and the goal. Give
  each function checks of its own, such as `get` for an index or `checked_add` for a sum,
  since a caller's checks don't count in it, and a function in a `.rs` file can't promise
  anything to its callers. A `while` needs a measure in `proofs/Invariants.antt`, and a
  bound there if an index or a shift in it needs one. A `for` over a range or a slice mostly
  needs nothing. Don't take `#![total]` out of `src/total.rt`.
- A module that is new in `src/lib.rs` goes into `src/total.rt` too. Neither has code of its
  own. Tests are the exception: they are declared in `lib.rs` only, so that Rattle never
  sees them, also when a test belongs to one module, as `quic_tests.rs` does.
- The vendored crates are proved in their own projects. Change them there, and copy them
  again. Their `src/plain.rs` stands in for the proved `.rt` files in Cargo's builds, and
  has to keep their interface and behaviour.
- A fault that the proofs should refuse goes into `tools/break_proofs.py`. Run it, with a
  new folder beside this repository, after a change to the proofs or to a parser.
- Write plain loops and short comments. People and the prover both have to follow the code.
  The sources have to compile with stable `rustc` too.
- Don't copy code from other implementations. Learning from them is fine, with credit in
  [THIRD_PARTY.md](THIRD_PARTY.md), which also lists anything else that comes from
  elsewhere, with its license.
- If a number in the README changes, measure it again and say how.
- A bug fix comes with a test that fails without it.

By sending a change, you agree that it is under the
[GNU General Public License, version 3](LICENSE), like the rest.
