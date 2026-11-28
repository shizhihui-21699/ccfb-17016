# sioc — static init/destroy order checker for the NIDS data plane

## The bug being prevented

A NIDS detection engine registers rule modules through globals (`RuleA g_ruleA;`
whose constructor calls `Registry::add`), reads a global policy singleton
(`g_policy`) during construction, and writes a global logger (`g_log`) during
destruction. A firmware relink reordered the translation units. Because
constructor order *is* link order, `g_ruleA`'s constructor ran before
`g_policy`'s — it read `mode == 0`, which is the "default permit" encoding — and
the device forwarded all traffic for the first seconds after boot. At shutdown
the logger was destroyed before the last alert writers ran, so those alerts
were written into a destroyed object.

These are two static-order bugs:
- **use-before-init (UBI)** — an initializer reads a global whose dynamic
  initializer has not run yet.
- **use-after-destroy (UAD)** — a destructor touches a global that has already
  been destroyed.

## Verified platform model (this toolchain)

| fact | how verified |
|---|---|
| ctor order == link order | linked same TUs in 3 orders, printed ctor traces |
| final Mach-O encodes order in `__TEXT,__init_offsets`; each u32 is an image-relative offset to a `__GLOBAL__sub_I_<src>` symbol | `otool -s __TEXT __init_offsets prog1` → `0x780 0x814 0x930`, matching `nm` addresses of the 3 sub_I symbols |
| ELF `.init_array` holds absolute vaddrs, same meaning | cross-built with `-target x86_64-unknown-linux-gnu -ffreestanding`, linked with `ld.lld`, dumped `.init_array` |
| within a TU, globals init in declaration order | `A(1) B sees A.v=1 A(2) C A(3)` |
| destruction is the exact reverse of construction, across TUs | `ctor a b c x / main / dtor x c b a` |
| dylib initializers run before the executable's | dylib `R2 ctor` printed before exe `R0 ctor` |
| `DYLD_PRINT_INITIALIZERS=1` gives ground truth | used to confirm the above |
| `hasConstantInitialization()==false` does NOT mean dynamic init (trivial zero-init goes to BSS) | AST + codegen cross-check |
| a var can be static-init but dynamic-dtor (`g_sd`), which still emits an init fn to register the dtor | AST + codegen |

## Architecture

```
src/
  Identity.{h,cpp}   stable var ids: mangled name (external) / USR (internal)
  Frontend.{h,cpp}   Clang Tooling: parse all TUs, emit ProgramModel
        - classifies each global with Clang's exact codegen predicate:
            DynamicInit  := has an initializer that is not a constant initializer
            DynamicDtor  := needsDestruction()
            IsActivated  := DynamicInit || DynamicDtor   (reserves an init slot)
        - per-TU ordered list of activated vars (declaration order) = the
          within-TU half of the total init order
        - effect analysis: for each initializer and destructor, which globals
          it reads/writes, following ctor member-initializer lists, direct
          calls, and every overrider of a virtual call (bounded, cycle-safe)
        - hot-path marking from [[clang::annotate("sioc::hot")]]
  Linker.{h,cpp}     reads final artifact (Mach-O / ELF) or link map
        - total dynamic-init order = concatenation of init-array entries across
          the dylib closure (deps before dependents, then the exe), each entry
          attributed to a TU via __GLOBAL__sub_I_<src>
        - exact init arrays preferred; link map / command-line order as fallback
  OrderGraph.{h,cpp} one linear timeline: each activated var gets an index,
        destroyed in reverse; effects expanded interprocedurally + virtually
  Diagnose.{h,cpp}   one inequality over (actor index, target index):
        read of a target whose dynamic init index > actor's      → UBI
        touch of a target whose index > actor's, in a dtor        → UAD
        (exemptions: target has no dynamic init / is trivially destructible)
  Fixit.{h,cpp}      constinit / construct-on-first-use / staged init, each with
        an explicit hot-path cost; guarded fixes rejected on the hot path
  main.cpp           CLI
```

### Why one activation index covers both hazards

Verified against the ABI: activations run in a total order `0..N-1`
(link order × declaration order), and destruction is the exact reverse. So for
actor `A` (index `ia`) touching target `T` (index `it`):

* `it > ia` in an initializer ⇒ `T` initializes later ⇒ **UBI**.
* `it > ia` in a destructor ⇒ `T` destroys earlier ⇒ **UAD**.

`constinit` fixes UBI but not UAD; that distinction is encoded in Fixit.

## The three hard requirements

### 1. Dynamic library load order affects the result

The tool must not silently assume a single link unit. `Linker` builds a
*load-unit forest*: the executable plus each dylib, in `LC_LOAD_DYLIB` order
(deps before dependents, post-order — matches dyld). Init order is the
post-order concatenation of each unit's init-array entries; the exe is last.
Destruction is the reverse. This is reported per unit so a user can see *which*
dylib introduces the hazard. When only a link map is available, the same
ordering is derived from the map's object-file order.

### 2. Function-local static guard is not free

`construct-on-first-use` (`static T& inst(){ static T x; return x; }`) inserts a
guard variable and an acquire load on **every** call. On a hot path (per-packet
rule evaluation, per-flow logging) that is a real cost. So the Fixit engine:
- prefers `constinit` when the initializer is a constant expression — zero cost,
  moved to compile time;
- when runtime construction is genuinely required, offers three options with
  explicit cost annotations: (a) construct-on-first-use only at cold
  registration time, with the hot path handed a raw pointer/reference cached
  once at startup; (b) an explicit `init_order::stage` function that runs
  construction in the right order once, before the data plane starts; (c) the
  `constinit`-compatible POD split (policy becomes a plain aggregate).
- never silently rewrites a hot-path access into a guarded call.

### 3. No extra check on the data plane hot path

The checker's own output must be a *build-time* artifact. The recommended
remediation for hot-path globals is one of:
- `constinit` (no runtime code at all), or
- an `initialize()` that populates a `constinit` pointer/atomic once at boot,
  so hot-path code dereferences a plain pointer (no guard, no branch).
The tool flags any proposed fix that would put a guard on a path it can prove is
hot (annotated via `[[clang::annotate("sioc::hot")]]` or a configurable list),
and reports it as "rejected fix".

## Analysis limits (honest)

- Effects are found by walking the bodies of functions reachable from a ctor /
  dtor, following direct calls and (where the callee is a definition in the
  analysed set) virtual dispatch to all overriders. Indirect calls through
  function pointers are reported as `unknown` effects rather than guessed.
- `constinit` eligibility uses Clang's own `hasConstantInitialization()` plus a
  manual check for trivially-destructible aggregates; where the variable is
  `extern`-declared in one TU and defined in another, the definition wins.
- The runtime order we predict matches the ABI (init-array post-order, reverse
  destruction). We validate against `DYLD_PRINT_INITIALIZERS` in tests.

## Validation

`test/fixtures` contains the exact NIDS shape plus variants (link order swapped,
dylib, constinit-fixed, construct-on-first-use-fixed). A test script builds each,
runs `sioc`, and asserts the expected diagnostics; a second script runs the
binaries under `DYLD_PRINT_INITIALIZERS` to confirm our predicted order equals
the runtime order.
