//===- sioc/Identity.cpp - Stable cross-TU identity for tracked globals -*- C++ -*-===//
#include "sioc/Identity.h"

#include "clang/AST/ASTContext.h"
#include "clang/AST/Decl.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/Mangle.h"
#include "clang/Basic/SourceManager.h"
#include "clang/UnifiedSymbolResolution/USRGeneration.h"

#include "llvm/ADT/SmallString.h"
#include "llvm/Support/raw_ostream.h"

using namespace clang;

namespace sioc {

static std::string mangledName(ASTContext &Ctx, const NamedDecl *D) {
  if (!D)
    return {};
  std::unique_ptr<MangleContext> MC(Ctx.createMangleContext());
  if (!MC->shouldMangleDeclName(D))
    return D->getNameAsString();
  llvm::SmallString<160> Buf;
  llvm::raw_svector_ostream OS(Buf);
  MC->mangleName(D, OS);
  return std::string(Buf.begin(), Buf.end());
}

static std::string usrOf(const Decl *D) {
  llvm::SmallString<160> Buf;
  if (clang::index::generateUSRForDecl(D, Buf))
    return {};
  return std::string(Buf.begin(), Buf.end());
}

std::string tuId(const std::string &Path) {
  // Use the final path component: clang and the linker both name
  // __GLOBAL__sub_I_<basename> after the source file, so the basename is the
  // key that connects AST facts to init-array entries.
  size_t Slash = Path.find_last_of("/\\");
  return Slash == std::string::npos ? Path : Path.substr(Slash + 1);
}

std::string variableId(ASTContext &Ctx, const VarDecl *VD) {
  if (!VD)
    return {};
  // A variable with external linkage is uniquely identified by its mangled name.
  // (>= UniqueExternalLinkage: external, unique-external, module linkage all
  //  denote "the same entity across TUs".)
  if (VD->getLinkageInternal() >= Linkage::UniqueExternal) {
    std::string M = mangledName(Ctx, VD);
    if (!M.empty())
      return M;
  }
  // Internal linkage: the USR includes the file, so distinct statics stay
  // distinct. Fall back to a hand-built id if USR generation declines.
  std::string U = usrOf(VD);
  if (!U.empty())
    return U;
  return tuId(Ctx.getSourceManager()
                  .getFilename(VD->getLocation())
                  .str()) +
         "@" + VD->getNameAsString();
}

std::string functionId(ASTContext &Ctx, const FunctionDecl *FD) {
  if (!FD)
    return {};
  std::string M = mangledName(Ctx, FD);
  if (!M.empty())
    return M;
  std::string U = usrOf(FD);
  if (!U.empty())
    return U;
  return tuId(Ctx.getSourceManager().getFilename(FD->getLocation()).str()) + "@" +
         FD->getQualifiedNameAsString();
}

} // namespace sioc
