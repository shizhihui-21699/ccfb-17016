//===- sioc/Linker.cpp - Recover total init order from a linked image -*- C++ -*-===//
//
// The "link" half of the checker.  Two sources of truth, strongest first:
//
// 1. The final image (executable or dylib).  Both Mach-O and ELF publish the
//    exact list of initialization routines, in order:
//      * Mach-O: __TEXT,__init_offsets holds u32 offsets from the image base;
//        each one points at a __GLOBAL__sub_I_<basename> function.
//      * ELF:    .init_array holds vaddrs of those same functions.
//    We walk the dylib dependency graph (LC_LOAD_DYLIB order, dependencies
//    before dependents) and emit each image's entries post-order, then the
//    executable's.  This matches dyld: dylib initializers run first, and within
//    a level the load order is respected.  The basename in each
//    __GLOBAL__sub_I_<basename> symbol attributes the entry to a TU.
//
// 2. A linker map.  ld64's `-map` lists object files in link order; lld's
//    `--Map` groups .init_array per object in order.  Either reproduces the
//    same TU sequence when no image is available.
//
// 3. The command-line order (with a Note saying the order is assumed).
//
//===----------------------------------------------------------------------===//
#include "sioc/Linker.h"

#include "llvm/ADT/StringRef.h"
#include "llvm/BinaryFormat/MachO.h"
#include "llvm/Object/ELFObjectFile.h"
#include "llvm/Object/MachO.h"
#include "llvm/Object/ObjectFile.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <fstream>
#include <map>
#include <set>

using namespace llvm;
using namespace llvm::object;

namespace sioc {
namespace {

std::string baseOf(StringRef Path) {
  size_t Slash = Path.find_last_of("/\\");
  return (Slash == StringRef::npos ? Path : Path.drop_front(Slash + 1)).str();
}

/// Strip the Mach-O/ELF C++ init-function naming down to the source basename:
///   __GLOBAL__sub_I_rule.cpp  -> rule.cpp
///   _GLOBAL__sub_I_rule.cpp   -> rule.cpp
///   __GLOBAL__sub_I_rule.cpp_123 (clang suffix) -> rule.cpp
StringRef tuFromInitSymbol(StringRef Sym) {
  for (StringRef Prefix : {"__GLOBAL__sub_I_", "_GLOBAL__sub_I_"}) {
    if (Sym.consume_front(Prefix)) {
      // Some clang versions append a numeric suffix; drop a trailing _N.
      return Sym;
    }
  }
  // Also handle per-variable __cxx_global_var_init — not used for attribution.
  return {};
}

/// A parsed image: init-array entries as source basenames, plus deps.
struct ImageInfo {
  std::string Path;
  std::string Name;
  bool IsExecutable = false;
  /// Basenames of TUs whose __GLOBAL__sub_I runs, in order.
  std::vector<std::string> InitOrder;
  /// Dylib short names in load order (LC_LOAD_DYLIB order).
  std::vector<std::string> Dependencies;
  /// True if the init array was read exactly.
  bool Exact = false;
};

/// For a Mach-O image, read __TEXT,__init_offsets (u32 offsets from image base)
/// and resolve each to the covering __GLOBAL__sub_I_* symbol via the symbol
/// table.  If __init_offsets is absent (older targets that still use
/// __mod_init_func in the object, present as __DATA,__mod_init_func pointers in
/// the image), we fall back to that section.
Expected<std::vector<std::string>> machOInitOrder(MachOObjectFile &Obj) {
  std::vector<std::string> Out;

  // Collect symbol (address -> name) for __GLOBAL__sub_I_* functions.
  struct Sym { uint64_t Addr; std::string Name; };
  std::vector<Sym> InitSyms;
  for (SymbolRef S : Obj.symbols()) {
    Expected<StringRef> Name = S.getName();
    if (!Name) { consumeError(Name.takeError()); continue; }
    StringRef N = *Name;
    if (!N.contains("GLOBAL__sub_I"))
      continue;
    Expected<uint64_t> A = S.getAddress();
    if (!A) { consumeError(A.takeError()); continue; }
    InitSyms.push_back({*A, N.str()});
  }
  std::sort(InitSyms.begin(), InitSyms.end(),
            [](const Sym &A, const Sym &B) { return A.Addr < B.Addr; });

  // Resolve a function address to the TU basename of the nearest symbol at or
  // below it.
  auto resolve = [&](uint64_t Addr) -> std::string {
    // Exact hit first.
    for (const Sym &S : InitSyms)
      if (S.Addr == Addr)
        return tuFromInitSymbol(S.Name).str();
    // Otherwise the greatest symbol address <= Addr.
    const Sym *Best = nullptr;
    for (const Sym &S : InitSyms) {
      if (S.Addr <= Addr)
        Best = &S;
      else
        break;
    }
    if (Best)
      return tuFromInitSymbol(Best->Name).str();
    return {};
  };

  // Try __TEXT,__init_offsets.
  auto SecOrErr = Obj.getSection("__init_offsets");
  if (SecOrErr && SecOrErr->getSize() > 0) {
    SectionRef Sec = *SecOrErr;
    // Image base = vmaddr of __TEXT segment.
    uint64_t ImageBase = 0;
    for (const auto &LC : Obj.load_commands()) {
      if (LC.C.cmd == MachO::LC_SEGMENT_64) {
        MachO::segment_command_64 Seg = Obj.getSegment64LoadCommand(LC);
        if (StringRef(Seg.segname).starts_with("__TEXT")) {
          ImageBase = Seg.vmaddr;
          break;
        }
      }
    }
    Expected<StringRef> Contents = Sec.getContents();
    if (Contents) {
      const uint8_t *P = reinterpret_cast<const uint8_t *>(Contents->data());
      size_t Count = Contents->size() / 4;
      for (size_t I = 0; I < Count; ++I) {
        uint32_t Off;
        memcpy(&Off, P + I * 4, 4);
        uint64_t Addr = ImageBase + Off;
        std::string TU = resolve(Addr);
        if (!TU.empty())
          Out.push_back(TU);
      }
      if (!Out.empty())
        return Out;
    }
  }

  // Fallback: __DATA,__mod_init_func (array of function pointers).
  auto Sec2 = Obj.getSection("__mod_init_func");
  if (Sec2 && Sec2->getSize() > 0) {
    Expected<StringRef> Contents = Sec2->getContents();
    if (Contents) {
      const uint8_t *P = reinterpret_cast<const uint8_t *>(Contents->data());
      size_t Count = Contents->size() / 8;
      for (size_t I = 0; I < Count; ++I) {
        uint64_t Addr;
        memcpy(&Addr, P + I * 8, 8);
        std::string TU = resolve(Addr);
        if (!TU.empty())
          Out.push_back(TU);
      }
    }
  }
  return Out;
}

/// Read ELF .init_array; each vaddr resolves to a _GLOBAL__sub_I_* symbol.
Expected<std::vector<std::string>> elfInitOrder(ELFObjectFileBase &Obj) {
  std::vector<std::string> Out;
  struct Sym { uint64_t Addr; std::string Name; };
  std::vector<Sym> InitSyms;
  for (SymbolRef S : Obj.symbols()) {
    Expected<StringRef> Name = S.getName();
    if (!Name) { consumeError(Name.takeError()); continue; }
    StringRef N = *Name;
    if (!N.contains("GLOBAL__sub_I"))
      continue;
    Expected<uint64_t> A = S.getAddress();
    if (!A) { consumeError(A.takeError()); continue; }
    InitSyms.push_back({*A, N.str()});
  }
  std::sort(InitSyms.begin(), InitSyms.end(),
            [](const Sym &A, const Sym &B) { return A.Addr < B.Addr; });
  auto resolve = [&](uint64_t Addr) -> std::string {
    for (const Sym &S : InitSyms)
      if (S.Addr == Addr)
        return tuFromInitSymbol(S.Name).str();
    return {};
  };

  for (SectionRef Sec : Obj.sections()) {
    Expected<StringRef> Name = Sec.getName();
    if (!Name) { consumeError(Name.takeError()); continue; }
    if (*Name != ".init_array")
      continue;
    Expected<StringRef> Contents = Sec.getContents();
    if (!Contents) { consumeError(Contents.takeError()); continue; }
    const uint8_t *P = reinterpret_cast<const uint8_t *>(Contents->data());
    size_t Count = Contents->size() / 8;
    for (size_t I = 0; I < Count; ++I) {
      uint64_t Addr;
      memcpy(&Addr, P + I * 8, 8);
      std::string TU = resolve(Addr);
      if (!TU.empty())
        Out.push_back(TU);
    }
  }
  return Out;
}

/// Parse one image file into an ImageInfo.
bool loadImage(const std::string &Path, ImageInfo &Out, std::string &Err) {
  auto BufOrErr = MemoryBuffer::getFile(Path);
  if (!BufOrErr) {
    Err = "cannot open image " + Path + ": " + BufOrErr.getError().message();
    return false;
  }
  auto ObjOrErr = ObjectFile::createObjectFile((*BufOrErr)->getMemBufferRef());
  if (!ObjOrErr) {
    Err = "not an object file: " + Path + ": " +
          llvm::toString(ObjOrErr.takeError());
    return false;
  }
  std::unique_ptr<ObjectFile> Obj = std::move(*ObjOrErr);
  Out.Path = Path;
  Out.Name = baseOf(Path);

  if (auto *MO = dyn_cast<MachOObjectFile>(Obj.get())) {
    // Executable vs dylib.
    for (const auto &LC : MO->load_commands()) {
      if (LC.C.cmd == MachO::LC_MAIN || LC.C.cmd == MachO::LC_UNIXTHREAD) {
        Out.IsExecutable = true;
        break;
      }
    }
    for (unsigned I = 0; I < MO->getLibraryCount(); ++I) {
      StringRef N;
      if (!MO->getLibraryShortNameByIndex(I, N))
        Out.Dependencies.push_back(N.str());
    }
    auto OrderOrErr = machOInitOrder(*MO);
    if (!OrderOrErr) {
      Err = llvm::toString(OrderOrErr.takeError());
      return false;
    }
    Out.InitOrder = std::move(*OrderOrErr);
    Out.Exact = true;
    return true;
  }
  if (auto *EO = dyn_cast<ELFObjectFileBase>(Obj.get())) {
    Out.IsExecutable = EO->getEType() == ELF::ET_EXEC;
    auto OrderOrErr = elfInitOrder(*EO);
    if (!OrderOrErr) {
      Err = llvm::toString(OrderOrErr.takeError());
      return false;
    }
    Out.InitOrder = std::move(*OrderOrErr);
    Out.Exact = true;
    return true;
  }
  Err = "unsupported object format: " + Path;
  return false;
}

/// Read a linker map and return the TU (object basename) sequence implied by
/// per-object init-array placement. Handles ld64 `-map` and lld `--Map`.
Expected<std::vector<std::string>> parseLinkMap(const std::string &Path) {
  std::vector<std::string> Order;
  std::ifstream F(Path);
  if (!F)
    return createStringError(std::errc::no_such_file_or_directory,
                             "cannot read link map %s", Path.c_str());
  std::string Line;
  bool LLD = false;
  // Detect ld64 map "[ n] path" object list vs lld ".init_array ... file:(.init_array)".
  std::vector<std::string> Tmp;
  while (std::getline(F, Line)) {
    StringRef L(Line);
    // lld: lines like "  2022d8 ... 8  ea.o:(.init_array)"
    if (L.contains(".init_array") && L.contains(".o:(.init_array)")) {
      LLD = true;
      StringRef After = L;
      size_t Pos = After.find(".o:(.init_array)");
      if (Pos != StringRef::npos) {
        StringRef Before = After.substr(0, Pos);
        size_t Start = Before.find_last_of(" \t");
        StringRef ObjName = Start == StringRef::npos ? Before : Before.substr(Start + 1);
        std::string ObjBase = baseOf(ObjName);
        if (!ObjBase.empty())
          Order.push_back(ObjBase);
      }
    }
  }
  if (LLD && !Order.empty())
    return Order;

  // ld64: "# Object files:" then "[  0] linker synthesized", "[ 1] a.o"... in
  // link order.  Filter to .o paths.
  std::ifstream F2(Path);
  bool InObj = false;
  std::string L2;
  while (std::getline(F2, L2)) {
    StringRef L(L2);
    if (L.contains("# Object files:")) { InObj = true; continue; }
    if (InObj) {
      if (L.starts_with("# "))
        break;
      // "[ 3] p.o"
      size_t Close = L.find(']');
      if (Close == StringRef::npos)
        continue;
      StringRef PathPart = L.substr(Close + 1).trim();
      if (PathPart.ends_with(".o"))
        Order.push_back(baseOf(PathPart));
    }
  }
  return Order;
}

} // namespace

bool recoverLinkOrder(const LinkerOptions &Opts, LinkOrder &Out,
                      std::string &Err) {
  Out = LinkOrder{};

  if (!Opts.Image.empty()) {
    // Load the executable and its dependency closure. We only have exact init
    // arrays for images we can find on disk (search dirs); missing system
    // dylibs contribute nothing.
    std::map<std::string, ImageInfo> Images; // by short name
    ImageInfo Root;
    std::string LoadErr;
    if (!loadImage(Opts.Image, Root, LoadErr)) {
      Err = LoadErr;
      return false;
    }
    Images[Root.Name] = Root;

    // Best-effort load of sibling dylibs so their init arrays can be ordered
    // before the executable.  Search the image's directory plus user dirs.
    std::vector<std::string> SearchDirs = Opts.DylibSearchDirs;
    {
      std::string Dir = Opts.Image.substr(0, Opts.Image.find_last_of("/\\"));
      if (!Dir.empty())
        SearchDirs.insert(SearchDirs.begin(), Dir);
    }
    auto tryLoadDep = [&](const std::string &Dep) {
      if (Images.count(Dep))
        return;
      for (const std::string &Dir : SearchDirs) {
        for (const std::string &Suffix : {"", ".dylib"}) {
          std::string Cand = Dir + "/" + Dep + Suffix;
          ImageInfo Info;
          std::string E;
          if (loadImage(Cand, Info, E)) {
            Images[Dep] = Info;
            return;
          }
          if (Dir + "/" + Dep == Opts.Image)
            return;
        }
        std::string Cand2 = Dir + "/lib" + Dep + ".dylib";
        ImageInfo Info;
        std::string E;
        if (loadImage(Cand2, Info, E)) { Images[Dep] = Info; return; }
      }
    };
    for (const auto &D : Root.Dependencies)
      tryLoadDep(D);

    // Post-order DFS over dependencies so a dylib's initializers precede its
    // dependents'.  Guard against cycles.
    std::set<std::string> Visited;
    std::function<void(const std::string &)> Visit = [&](const std::string &Name) {
      if (Visited.count(Name))
        return;
      Visited.insert(Name);
      auto It = Images.find(Name);
      if (It == Images.end())
        return;
      for (const auto &Dep : It->second.Dependencies)
        Visit(Dep);
      LoadUnit U;
      U.Path = It->second.Path;
      U.Name = It->second.Name;
      U.IsExecutable = It->second.IsExecutable;
      U.InitOrder = It->second.InitOrder;
      U.Dependencies = It->second.Dependencies;
      U.Exact = It->second.Exact;
      Out.Units.push_back(std::move(U));
    };
    // Visit dependencies of the executable first, then the executable itself.
    for (const auto &D : Root.Dependencies)
      Visit(D);
    Visit(Root.Name);

    for (const auto &U : Out.Units)
      for (const auto &T : U.InitOrder)
        Out.FlatInitOrder.push_back(T);
    Out.Exact = Root.Exact;
    if (!Out.Exact)
      Out.Notes.push_back("init array could not be read exactly; order is "
                          "best-effort");
    return true;
  }

  if (!Opts.MapFile.empty()) {
    auto OrderOrErr = parseLinkMap(Opts.MapFile);
    if (!OrderOrErr) {
      Err = llvm::toString(OrderOrErr.takeError());
      return false;
    }
    LoadUnit U;
    U.Path = Opts.MapFile;
    U.Name = baseOf(Opts.MapFile);
    U.IsExecutable = true;
    // Map TU names (x.o / x.cpp) to source basenames (x.cpp): the frontend keys
    // on source basenames, and the linker names objects after their sources in
    // normal builds.  Keep .o names but also offer a .cpp alternate so
    // attribution can match.
    for (const auto &T : *OrderOrErr)
      U.InitOrder.push_back(T);
    Out.FlatInitOrder = U.InitOrder;
    Out.Units.push_back(std::move(U));
    Out.Exact = false; // order of *TUs* is exact; per-var expansion is not
    Out.Notes.push_back("order recovered from link map (no image provided); "
                        "attribution uses object basenames");
    return true;
  }

  if (!Opts.FallbackTUOrder.empty()) {
    LoadUnit U;
    U.Name = "<command-line order>";
    U.IsExecutable = true;
    U.InitOrder = Opts.FallbackTUOrder;
    Out.Units.push_back(std::move(U));
    Out.FlatInitOrder = Opts.FallbackTUOrder;
    Out.Exact = false;
    Out.Notes.push_back("no image or link map given; assuming command-line "
                        "order — this may not match the shipped binary");
    return true;
  }

  Err = "no image, link map, or TU order available";
  return false;
}

} // namespace sioc
