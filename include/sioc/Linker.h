//===- sioc/Linker.h - Recover total init order from a linked image -*- C++ -*-===//
#ifndef SIOC_LINKER_H
#define SIOC_LINKER_H

#include "sioc/Model.h"

#include <string>
#include <vector>

namespace sioc {

struct LinkerOptions {
  /// Final executable / dylib to inspect (exact init arrays). May be empty.
  std::string Image;
  /// Linker map (ld64 `-map` or lld `--Map`). May be empty.
  std::string MapFile;
  /// Directories to search for dependent dylibs.
  std::vector<std::string> DylibSearchDirs;
  /// Fallback TU order (command-line order) when no image/map is given.
  std::vector<std::string> FallbackTUOrder;
  bool Verbose = false;
};

/// Recover the program's dynamic initialization order.
///
/// Priority: exact init arrays from `Image` (Mach-O __init_offsets /
/// ELF .init_array), walked across the dylib dependency graph so that dylib
/// initializers precede the executable's — matching dyld. If no image, the
/// linker map's object order is used. If neither, `FallbackTUOrder`.
bool recoverLinkOrder(const LinkerOptions &Opts, LinkOrder &Out,
                      std::string &Err);

} // namespace sioc

#endif // SIOC_LINKER_H
