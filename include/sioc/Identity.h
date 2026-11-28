//===- sioc/Identity.h - Stable cross-TU identity for tracked globals -*- C++ -*-===//
#ifndef SIOC_IDENTITY_H
#define SIOC_IDENTITY_H

#include <string>

namespace clang {
class ASTContext;
class VarDecl;
class FunctionDecl;
} // namespace clang

namespace sioc {

/// Produce a stable identity string for a namespace-scope variable that is the
/// same in every translation unit that sees the same definition, and distinct
/// for distinct internal-linkage variables.
///
/// * externally-linked variables: the Itanium mangled name ("g_policy",
///   "_ZN3app6Policy8instanceE").
/// * internal-linkage / anonymous-namespace variables: the USR, prefixed by the
///   defining file, so two TUs' `static int counter;` never collide.
std::string variableId(clang::ASTContext &Ctx, const clang::VarDecl *VD);

/// Mangled identity for a function, used to key the interprocedural effect map.
std::string functionId(clang::ASTContext &Ctx, const clang::FunctionDecl *FD);

/// A stable identifier for a whole translation unit derived from its path.
std::string tuId(const std::string &Path);

} // namespace sioc

#endif // SIOC_IDENTITY_H
