//===- sioc/Model.h - Shared data model for the static init-order checker -*- C++ -*-===//
//
// sioc: cross-translation-unit static initialization / destruction order checker.
//
// Pipeline:
//
//   frontend (Clang AST)  ──►  Linker  ──►  OrderGraph  ──►  Diagnose / Fixit
//     globals, activation      init-array      one linear       use-before-init,
//     order within TU,         order, TU       timeline with    use-after-destroy,
//     ctor/dtor effects        attribution     init & dtor      remediations
//                                              indices
//
// The central, empirically-verified observation is that a single *activation
// index* per variable determines both hazards:
//
//   * variables are activated (their dynamic initializer runs, or their
//     destructor is registered) in a total order 0..N-1;
//   * destruction happens in the exact reverse of that order.
//
// Therefore, when variable V (index iv) touches variable W (index iw):
//   iw > iv  ⇒  W is initialized after V   ⇒  a READ in V's initializer is
//                                             use-before-init;
//   iw > iv  ⇒  W is destroyed before V    ⇒  any access in V's destructor is
//                                             use-after-destroy.
//
// (Both are the same inequality; the exemptions differ and are applied in
// Diagnose.cpp: a constinit/BSS variable has no dynamic initializer to wait
// for, and a trivially-destructible variable is never destroyed.)
//
//===----------------------------------------------------------------------===//
#ifndef SIOC_MODEL_H
#define SIOC_MODEL_H

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace sioc {

/// How an access relates to the object it names.
enum class AccessKind { Read, Write, ReadWrite };

/// One access to a tracked global, discovered inside an initializer or
/// destructor (directly or through calls).
struct Access {
  AccessKind Kind = AccessKind::Read;
  /// Id of the accessed GlobalVar.
  std::string VarId;
  /// Function the access occurs in (mangled id); empty if it occurs in the
  /// initializer expression itself rather than a function body.
  std::string InFunction;
  /// Source file (basename) and line for reporting.
  std::string File;
  unsigned Line = 0;
};

/// One tracked namespace-scope variable.
struct GlobalVar {
  /// Stable cross-TU identity: mangled name (external linkage) or USR
  /// (internal linkage). See Identity.h.
  std::string Id;
  /// Human-readable name for diagnostics.
  std::string DisplayName;
  /// Basename of the defining TU (matches __GLOBAL__sub_I_<basename>).
  std::string TU;
  /// Full path of the defining TU.
  std::string TUPath;
  unsigned Line = 0;
  unsigned Column = 0;
  std::string TypeName;

  /// True if a dynamic initializer must run (Clang: has an initializer that is
  /// not a constant initializer).
  bool DynamicInit = false;
  /// True if a destructor must be registered (Clang: needsDestruction()).
  bool DynamicDtor = false;
  /// True if this variable can be made `constinit`: its initializer is a
  /// constant initializer and its type is trivially destructible.
  bool ConstinitEligible = false;

  /// Does this variable reserve a slot in the init array / __GLOBAL__sub_I?
  /// Exactly the predicate Clang's codegen uses.
  bool IsActivated() const { return DynamicInit || DynamicDtor; }

  /// True if this variable is accessed from a function annotated
  /// [[clang::annotate("sioc::hot")]] — i.e. on the data-plane hot path.  A fix
  /// for it must not introduce a guard or a branch.
  bool HotPath = false;

  /// Effects of this variable's own dynamic initialization.  `CtorDirect` holds
  /// accesses made by the initializer expression itself; `CtorCalls` holds
  /// functions invoked while constructing it (their bodies are analysed and
  /// merged in OrderGraph).
  std::vector<std::string> CtorCalls;
  /// Virtual methods invoked during construction; expanded to all overriders.
  std::vector<std::string> CtorVirtualCalls;
  std::vector<Access> CtorDirect;
  /// True if a ctor effect escapes the analysed set (indirect call); the report
  /// then says "possibly incomplete".
  bool CtorOpaque = false;
  /// Effects of this variable's destruction.
  std::vector<std::string> DtorCalls;
  std::vector<std::string> DtorVirtualCalls;
  std::vector<Access> DtorDirect;
  bool DtorOpaque = false;
};

/// Direct effects of one function body plus the functions it calls.  Merged
/// across translation units by Id before interprocedural expansion.
struct FunctionEffects {
  std::string Id;
  std::vector<Access> Direct;
  std::vector<std::string> Callees;
  /// Methods reached only through virtual dispatch: at expansion time these are
  /// resolved to every overrider in the program (see ProgramModel::Overriders).
  std::vector<std::string> VirtualCallees;
  /// True if the body contains an indirect call (function pointer) we could not
  /// resolve; the analysis reports effects as possibly incomplete rather than
  /// silently under-approximating.
  bool HasOpaqueCall = false;
};

/// One translation unit the frontend parsed.
struct TUModel {
  /// Path as given on the command line.
  std::string Path;
  /// Basename (the key embedded in __GLOBAL__sub_I_<basename>).
  std::string Base;
  /// Activated variables declared in this TU, in declaration order. This is the
  /// order Clang emits their init calls inside __GLOBAL__sub_I.
  std::vector<std::string> ActivationOrder;
  /// Every tracked global declared/defined here (activated or not).
  std::vector<std::string> Globals;
  /// Basename of the file as it appears in diagnostics.
  bool HadInitPriority = false;
};

/// The whole program as the frontend sees it.
struct ProgramModel {
  /// All tracked variables keyed by Id.
  std::map<std::string, GlobalVar> Vars;
  /// All function effect summaries keyed by Id.
  std::map<std::string, FunctionEffects> Functions;
  /// Translation units, in command-line order.
  std::vector<TUModel> TUs;

  /// Variables read from functions annotated [[clang::annotate("sioc::hot")]].
  /// Collected as seen and applied to `Vars` after all TUs are parsed, so a hot
  /// read in one function is not lost because the variable's definition was
  /// visited in a different TU or position.
  std::set<std::string> HotVarIds;

  /// Virtual method Id -> ids of every method that overrides it anywhere in the
  /// program.  A virtual call is expanded to all of these (the conservative,
  /// sound choice: if any overrider touches the global, the call may too).
  std::map<std::string, std::vector<std::string>> Overriders;

  const GlobalVar *find(const std::string &Id) const {
    auto It = Vars.find(Id);
    return It == Vars.end() ? nullptr : &It->second;
  }
};

/// One loaded image (executable or dylib) with the order in which its
/// initialization runs.
struct LoadUnit {
  /// File the image was read from.
  std::string Path;
  /// Basename of the image.
  std::string Name;
  /// Is this the main executable?
  bool IsExecutable = false;
  /// Basenames of translation units whose __GLOBAL__sub_I functions appear in
  /// this image's init array, in the order they run.
  std::vector<std::string> InitOrder;
  /// Dylib dependencies, in load order (dependencies before dependents).
  std::vector<std::string> Dependencies;
  /// Whether init order came from an exact init array (true) or was
  /// reconstructed from a link map / assumed (false).
  bool Exact = false;
};

/// The complete initialization order across all loaded images.
struct LinkOrder {
  std::vector<LoadUnit> Units; // in the order their initializers run
  /// Flat list of TU basenames in the order their __GLOBAL__sub_I functions run.
  std::vector<std::string> FlatInitOrder;
  bool Exact = false;
  /// Non-fatal problems worth surfacing (e.g. "link map absent, using
  /// command-line order").
  std::vector<std::string> Notes;
};

} // namespace sioc

#endif // SIOC_MODEL_H
