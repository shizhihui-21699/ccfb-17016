//===- sioc/Frontend.h - Clang frontend: build ProgramModel from sources -*- C++ -*-===//
#ifndef SIOC_FRONTEND_H
#define SIOC_FRONTEND_H

#include "sioc/Model.h"

#include <string>
#include <vector>

namespace sioc {

struct FrontendOptions {
  /// Source files (and their compile flags, after "--").
  std::vector<std::string> Sources;
  std::vector<std::string> CompileArgs;
  /// Whether to follow function bodies into other translation units of the same
  /// program when merging effects. (Effects are always collected per-TU; this
  /// only affects whether cross-TU inline definitions are trusted.)
  bool Verbose = false;
};

/// Parse every source with Clang and produce the program model. Returns false
/// and prints a diagnostic on fatal error.
bool buildProgramModel(const FrontendOptions &Opts, ProgramModel &Out,
                       std::string &Err);

} // namespace sioc

#endif // SIOC_FRONTEND_H
