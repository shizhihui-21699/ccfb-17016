# sioc — static initialization / destruction order checker

`sioc` finds cross-translation-unit **use-before-init** (UBI) and
**use-after-destroy** (UAD) bugs in C++ programs whose correctness depends on
the order global objects are constructed. It combines a **Clang AST frontend**
with **link-map / final-image analysis** so it reports the order the *shipped
binary* actually uses, not the order you happened to compile the files in.

It was written for a network intrusion-prevention device whose detection engine
registers rule modules through global constructors and reads a global policy
singleton and logger. A firmware relink reordered translation units; the rule
constructor ran before the policy (reading the zero-initialized *default-permit*
state, so the box forwarded all traffic for the first seconds), and at shutdown
the logger was destroyed before the last alert writers ran, so those alerts went
into a destroyed object.

## Why order == link order (this is the whole bug)

C++ does not define the initialization order of globals across translation
units. In practice the ABI emits one `__GLOBAL__sub_I_<source>` function per TU
and runs them in **link order**; within a TU, globals run in **declaration
order**. Destruction is the exact reverse. Relinking with a different object
order silently changes which globals exist when a constructor runs. `sioc`
reads the real order out of the built artifact:

* **Mach-O:** `__TEXT,__init_offsets` — a `u32` offset per `__GLOBAL__sub_I_*`,
  resolved against the symbol table.
* **ELF:** `.init_array` — the absolute addresses of the same functions.

It walks the dylib dependency graph (dependencies before dependents, matching
`dyld`), then the executable. A linker map (`ld64 -map`, `lld --Map`) or the
command-line order is the fallback.

## Usage

```sh
sioc [opts] <sources...> -- <clang args...>

# check the actual shipped binary (best)
sioc --image=build/nidsd policy.cpp logger.cpp rule.cpp registry.cpp main.cpp \
     -- -std=c++20 -Iinclude

# a shared-library plugin: dylibs load first, so their initializers run first
sioc --image=build/nidsd --search-dir=build policy.cpp logger.cpp rule.cpp \
     registry.cpp main.cpp -- -std=c++20

# fall back to a linker map when you cannot ship the binary
sioc --map=build/nidsd.map policy.cpp rule.cpp -- -std=c++20

# mark a variable as hot path; fixes that would add a guard are rejected
sioc --image=build/nidsd --hot=g_policy ...
```

Options:

| option | meaning |
|---|---|
| `--image=PATH` | final executable or dylib; exact init order |
| `--map=PATH` | linker map (`ld64 -map` / `lld --Map`) |
| `--search-dir=DIR` | where to look for dependent dylibs (repeatable) |
| `--hot=NAME` | variable on the data-plane hot path (repeatable) |
| `--json` | machine-readable output |
| `--show-order` | print the recovered initialization order |
| `--no-fixit` | suppress remediation text |
| `-v`, `--verbose` | |

Exit codes: `0` clean, `1` hazards found, `2` usage, `3` frontend, `4` link.

## The model, in one inequality

Every activated variable gets an index `i` in the total initialization order.
Destruction is the reverse. When variable `A` (index `ia`) touches variable `T`
(index `it`):

* initialization: `it > ia` ⇒ `T` is not yet initialized ⇒ **use-before-init**
  (exempt when `T` has no dynamic initializer — constinit/BSS is ready at load);
* destruction: `it > ia` ⇒ `T` was already destroyed ⇒ **use-after-destroy**
  (exempt when `T` is trivially destructible).

Same inequality, because destruction mirrors construction.

A *read* before init is an error (UB / fail-open). A *write* before init is a
warning (the write is clobbered by the later initializer).

## What it understands

* Constructor **member-initializer lists** (`R(): m(g.v) {}`) — a read that is
  not in the constructor body.
* **Interprocedural** effects: `RuleA ctor → Registry::add() → g_policy`, across
  TUs.
* **Virtual dispatch**: a virtual call is expanded to every overrider in the
  program (sound over-approximation).
* **Dylib vs executable** load order — the same sources are clean or hazardous
  depending on which image holds which object.
* **Constant-initialization classification**: exactly Clang's codegen predicate
  (`!isConstantInitializer() || needsDestruction()`), so predicted init
  functions match what the compiler actually emits.

## Remediations, and the hot-path constraint

For each hazard it offers, in order:

1. **`constinit`** — zero runtime cost, no guard, always hot-path safe. Requires
   a constant initializer and constant destruction (i.e. usually restructuring
   the type into a plain aggregate). Fixes UBI; does **not** fix UAD (a constinit
   object with a non-trivial destructor is still destroyed in reverse order).
2. **Construct-on-first-use** function-local static — fixes UBI, adds a guard
   variable and an acquire load to **every** call. **Rejected** for variables on
   the hot path.
3. **Explicit staged initialization** — construct in a controlled order before
   the data plane starts and expose a `constinit` pointer that the hot path
   dereferences (one load, no guard). Recommended for hot-path singletons; pair
   with an explicit teardown for UAD.

The tool never proposes turning a hot-path access into a guarded call. Mark hot
variables with `--hot=` or annotate the reading function with
`[[clang::annotate("sioc::hot")]]`.

## Limits (honest)

* Function-pointer calls are opaque: the initializer is reported as
  `opaque-effects` ("possibly incomplete") rather than silently assumed clean.
* Virtual calls are expanded to all overriders, which can over-report if an
  overrider is never actually installed in that object.
* Order is only exact when `--image` is given. With `--map` or nothing, the
  report says so and the verdict is indicative.

## Build

Requires LLVM/Clang with LibTooling (tested with Homebrew LLVM 23 on macOS,
arm64).

```sh
cmake -S . -B build -DCMAKE_PREFIX_PATH=/opt/homebrew/opt/llvm
cmake --build build -j
./test/run_tests.sh          # 16 end-to-end checks
```

`test/run_tests.sh` builds the NIDS fixture in several link orders, runs the
binaries to confirm the real fail-open and lost-alert behaviour, and asserts
that `sioc`'s recovered TU order equals an independent `otool`+`nm` decoding of
the binary's `__init_offsets`.

## Layout

```
include/sioc/   Model, Identity, Frontend, Linker, OrderGraph, Diagnose, Fixit
src/            implementations
test/fixtures/  nids (the bug), constinit (fixed), hotpath (guard rejected)
docs/DESIGN.md  design notes and the platform facts this is built on
```
