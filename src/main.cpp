//===- sioc/main.cpp - CLI driver -*- C++ -*-===//
//
// Usage:
//   sioc [opts] <sources...> -- [clang args...]
//
//   --image=<path>        final executable or dylib (exact init order)
//   --map=<path>          linker map (ld64 -map / lld --Map)
//   --search-dir=<dir>    where to look for dependent dylibs (repeatable)
//   --hot=<name>          variable on the data-plane hot path (repeatable)
//   --json                machine-readable output
//   --show-order          print the recovered activation order
//   --no-fixit            suppress remediation text
//   -v / --verbose
//
// Exit codes: 0 clean, 1 hazards found, 2 usage, 3 frontend, 4 link analysis.
//
//===----------------------------------------------------------------------===//
#include "sioc/Diagnose.h"
#include "sioc/Fixit.h"
#include "sioc/Frontend.h"
#include "sioc/Linker.h"
#include "sioc/Model.h"
#include "sioc/OrderGraph.h"
#include "sioc/Version.h"

#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/raw_ostream.h"

#include <sstream>
#include <string>
#include <vector>

using namespace llvm;
using namespace sioc;

namespace {

struct Args {
  std::string Image;
  std::string Map;
  std::vector<std::string> SearchDirs;
  std::vector<std::string> Hot;
  std::vector<std::string> Sources;
  std::vector<std::string> CompileArgs;
  bool Json = false;
  bool ShowOrder = false;
  bool NoFixit = false;
  bool Verbose = false;
};

bool startsWith(const std::string &S, const std::string &P) {
  return S.rfind(P, 0) == 0;
}

/// Parse argv.  Options are recognized before "--"; everything after "--" is a
/// clang argument.  Non-option tokens before "--" are sources.
bool parseArgs(int argc, char **argv, Args &A, std::string &Err) {
  bool AfterDashDash = false;
  for (int I = 1; I < argc; ++I) {
    std::string V = argv[I];
    if (AfterDashDash) { A.CompileArgs.push_back(V); continue; }
    if (V == "--") { AfterDashDash = true; continue; }
    if (V == "--image" || startsWith(V, "--image=")) {
      A.Image = V == "--image" ? (I + 1 < argc ? argv[++I] : "") : V.substr(8);
    } else if (V == "--map" || startsWith(V, "--map=")) {
      A.Map = V == "--map" ? (I + 1 < argc ? argv[++I] : "") : V.substr(6);
    } else if (V == "--search-dir" || startsWith(V, "--search-dir=")) {
      A.SearchDirs.push_back(V == "--search-dir"
                                 ? (I + 1 < argc ? argv[++I] : "")
                                 : V.substr(13));
    } else if (V == "--hot" || startsWith(V, "--hot=")) {
      A.Hot.push_back(V == "--hot" ? (I + 1 < argc ? argv[++I] : "") : V.substr(6));
    } else if (V == "--json") {
      A.Json = true;
    } else if (V == "--show-order") {
      A.ShowOrder = true;
    } else if (V == "--no-fixit") {
      A.NoFixit = true;
    } else if (V == "-v" || V == "--verbose") {
      A.Verbose = true;
    } else if (V == "-h" || V == "--help") {
      Err = "help";
      return false;
    } else if (!V.empty() && V[0] == '-' && V != "-") {
      Err = "unknown option: " + V;
      return false;
    } else {
      A.Sources.push_back(V);
    }
  }
  if (A.Sources.empty()) {
    Err = "no source files";
    return false;
  }
  return true;
}

std::string jsonEscape(const std::string &S) {
  std::string O;
  for (char C : S) {
    switch (C) {
    case '"': O += "\\\""; break;
    case '\\': O += "\\\\"; break;
    case '\n': O += "\\n"; break;
    case '\r': O += "\\r"; break;
    case '\t': O += "\\t"; break;
    default: O += C;
    }
  }
  return O;
}

const char *sevName(Severity S) {
  switch (S) {
  case Severity::Error: return "error";
  case Severity::Warning: return "warning";
  case Severity::Note: return "note";
  }
  return "note";
}

const char *kindName(DiagKind K) {
  switch (K) {
  case DiagKind::UseBeforeInit: return "use-before-init";
  case DiagKind::UseAfterDestroy: return "use-after-destroy";
  case DiagKind::InitOrderCrash: return "init-order";
  case DiagKind::OpaqueEffects: return "opaque-effects";
  }
  return "?";
}

const char *accessName(AccessKind K) {
  switch (K) {
  case AccessKind::Read: return "read";
  case AccessKind::Write: return "write";
  case AccessKind::ReadWrite: return "readwrite";
  }
  return "read";
}

void printOrderText(const ProgramModel &P, const Graph &G, raw_ostream &OS) {
  OS << "\n== Recovered initialization order ==\n";
  for (const Activation &A : G.Order) {
    const GlobalVar *GV = P.find(A.VarId);
    OS << "  [" << A.Index << "] " << (GV ? GV->DisplayName : A.VarId) << "  ("
       << A.TU << ")";
    if (GV) {
      if (GV->DynamicInit && GV->DynamicDtor) OS << "  init+dtor";
      else if (GV->DynamicInit) OS << "  init";
      else if (GV->DynamicDtor) OS << "  dtor-registration";
      if (GV->ConstinitEligible) OS << "  [constinit-eligible]";
    }
    OS << "\n";
  }
  OS << "  (destruction runs in reverse of this order)\n";
}

void printHelp(raw_ostream &OS) {
  OS << "sioc " << sioc::kVersion
     << " — static initialization/destruction order checker\n\n"
        "Usage: sioc [opts] <sources...> -- [clang args...]\n\n"
        "Options:\n"
        "  --image=<path>      final executable/dylib (exact init order)\n"
        "  --map=<path>        linker map (ld64 -map / lld --Map)\n"
        "  --search-dir=<dir>  dylib search directory (repeatable)\n"
        "  --hot=<name>        hot-path variable (repeatable)\n"
        "  --json              machine-readable output\n"
        "  --show-order        print recovered activation order\n"
        "  --no-fixit          suppress remediation text\n"
        "  -v, --verbose\n"
        "  -h, --help\n\n"
        "Exit: 0 clean, 1 hazards, 2 usage, 3 frontend, 4 link analysis.\n";
}

} // namespace

int main(int argc, char **argv) {
  InitLLVM X(argc, argv);
  Args A;
  std::string Err;
  if (!parseArgs(argc, argv, A, Err)) {
    if (Err == "help") {
      printHelp(outs());
      return 0;
    }
    errs() << "sioc: " << Err << "\n";
    return 2;
  }

  raw_ostream &OS = outs();

  FrontendOptions FOpts;
  FOpts.Sources = A.Sources;
  FOpts.CompileArgs = A.CompileArgs;
  FOpts.Verbose = A.Verbose;
  ProgramModel PM;
  if (!buildProgramModel(FOpts, PM, Err)) {
    errs() << "sioc: frontend error: " << Err << "\n";
    return 3;
  }

  LinkerOptions LOpts;
  LOpts.Image = A.Image;
  LOpts.MapFile = A.Map;
  LOpts.DylibSearchDirs = A.SearchDirs;
  LOpts.Verbose = A.Verbose;
  for (const auto &S : A.Sources) {
    size_t Slash = S.find_last_of("/\\");
    LOpts.FallbackTUOrder.push_back(Slash == std::string::npos
                                        ? S
                                        : S.substr(Slash + 1));
  }

  LinkOrder LO;
  if (!recoverLinkOrder(LOpts, LO, Err)) {
    errs() << "sioc: link analysis error: " << Err << "\n";
    return 4;
  }

  Graph G;
  buildGraph(PM, LO, G);
  std::vector<Diagnostic> Diags = diagnose(PM, G);

  FixitOptions FxOpts;
  FxOpts.HotPathVars = A.Hot;

  int Errors = 0, Warnings = 0;
  for (const Diagnostic &D : Diags) {
    if (D.Sev == Severity::Error) ++Errors;
    else if (D.Sev == Severity::Warning) ++Warnings;
  }

  if (A.Json) {
    OS << "{\n";
    OS << "  \"exact_order\": " << (LO.Exact ? "true" : "false") << ",\n";
    OS << "  \"units\": [";
    for (size_t I = 0; I < LO.Units.size(); ++I) {
      if (I) OS << ",";
      OS << "{\"name\":\"" << jsonEscape(LO.Units[I].Name)
         << "\",\"executable\":" << (LO.Units[I].IsExecutable ? "true" : "false")
         << ",\"exact\":" << (LO.Units[I].Exact ? "true" : "false") << "}";
    }
    OS << "],\n";
    OS << "  \"notes\": [";
    bool FirstNote = true;
    for (const std::string &N : LO.Notes) {
      if (!FirstNote) OS << ",";
      FirstNote = false;
      OS << "\"" << jsonEscape(N) << "\"";
    }
    for (const std::string &N : G.Notes) {
      if (!FirstNote) OS << ",";
      FirstNote = false;
      OS << "\"" << jsonEscape(N) << "\"";
    }
    OS << "],\n";
    OS << "  \"activation_order\": [";
    for (size_t I = 0; I < G.Order.size(); ++I) {
      if (I) OS << ",";
      const GlobalVar *GV = PM.find(G.Order[I].VarId);
      OS << "{\"index\":" << G.Order[I].Index << ",\"var\":\""
         << jsonEscape(GV ? GV->DisplayName : G.Order[I].VarId)
         << "\",\"tu\":\"" << jsonEscape(G.Order[I].TU) << "\"}";
    }
    OS << "],\n";
    OS << "  \"diagnostics\": [";
    for (size_t I = 0; I < Diags.size(); ++I) {
      const Diagnostic &D = Diags[I];
      if (I) OS << ",";
      const GlobalVar *Act = PM.find(D.ActorVar);
      const GlobalVar *T = PM.find(D.TargetVar);
      OS << "\n    {\"kind\":\"" << kindName(D.Kind) << "\",\"severity\":\""
         << sevName(D.Sev) << "\",\"actor\":\""
         << jsonEscape(Act ? Act->DisplayName : D.ActorVar) << "\",\"target\":\""
         << jsonEscape(T ? T->DisplayName : D.TargetVar) << "\",\"access\":\""
         << accessName(D.Access) << "\",\"file\":\"" << jsonEscape(D.File)
         << "\",\"line\":" << D.Line << ",\"actor_index\":" << D.ActorIndex
         << ",\"target_index\":" << D.TargetIndex << "}";
    }
    if (Diags.empty())
      OS << "],\n";
    else
      OS << "\n  ],\n";
    OS << "  \"errors\": " << Errors << ",\n  \"warnings\": " << Warnings
       << "\n}\n";
    return Errors > 0 ? 1 : 0;
  }

  // ---- human-readable report ----
  OS << "sioc " << sioc::kVersion << " — static init/destroy order check\n";
  OS << "  units: ";
  for (size_t I = 0; I < LO.Units.size(); ++I) {
    if (I) OS << " -> ";
    OS << LO.Units[I].Name << (LO.Units[I].IsExecutable ? " (exe)" : "");
  }
  OS << "\n  order source: "
     << (LO.Exact ? "exact init arrays" : "link map / assumed") << "\n";
  for (const std::string &N : LO.Notes)
    OS << "  note: " << N << "\n";
  for (const std::string &N : G.Notes)
    OS << "  note: " << N << "\n";

  if (A.ShowOrder)
    printOrderText(PM, G, OS);

  OS << "\n";
  bool AnyHazard = false;
  for (const Diagnostic &D : Diags) {
    if (D.Sev == Severity::Note) {
      OS << "note: " << kindName(D.Kind) << ": " << D.Message << "\n"
         << "  (" << D.File << ":" << D.Line << ")\n\n";
      continue;
    }
    AnyHazard = true;
    const GlobalVar *Act = PM.find(D.ActorVar);
    const GlobalVar *T = PM.find(D.TargetVar);
    const std::string Actor = Act ? Act->DisplayName : D.ActorVar;
    const std::string Target = T ? T->DisplayName : D.TargetVar;

    OS << sevName(D.Sev) << ": " << kindName(D.Kind) << ": `" << Actor << "` "
       << (D.Kind == DiagKind::UseBeforeInit ? "accesses" : "touches") << " `"
       << Target << "` "
       << (D.Kind == DiagKind::UseBeforeInit ? "before it is initialized"
                                             : "after it is destroyed")
       << "\n  at " << D.File << ":" << D.Line << "  (access: "
       << accessName(D.Access) << ")\n"
       << "  init order: `" << Target << "` step " << D.TargetIndex << ", `"
       << Actor << "` step " << D.ActorIndex << "\n";

    if (!A.NoFixit) {
      for (const Fixit &F : suggestFixes(D, PM, G, FxOpts)) {
        OS << "\n  * " << F.Title << (F.HotPathSafe ? "  [hot-path safe]" : "")
           << "\n";
        std::istringstream Body(F.Body);
        std::string Line;
        while (std::getline(Body, Line))
          OS << "      " << Line << "\n";
      }
    }
    OS << "\n";
  }
  if (!AnyHazard)
    OS << "No use-before-init or use-after-destroy hazards found.\n";
  OS << Errors << " error(s), " << Warnings << " warning(s)\n";
  return Errors > 0 ? 1 : 0;
}
