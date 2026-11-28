//===- sioc/Frontend.cpp - Clang frontend: build ProgramModel from sources -*- C++ -*-===//
//
// The "compiler frontend" half of the checker.  For every translation unit it
// records:
//
//   * every namespace-scope variable, classified with the *exact* predicate
//     Clang's codegen uses to decide whether it reserves an init-array slot:
//         DynamicInit := has an initializer that is not a constant initializer
//         DynamicDtor := needsDestruction()
//     (verified against emitted __cxx_global_var_init / __GLOBAL__sub_I fns).
//   * the order of activated variables inside __GLOBAL__sub_I_<basename>:
//     Clang emits one call per variable in declaration order, which is the
//     within-TU half of the total initialization order.
//   * the effects of every function body: which tracked globals it reads or
//     writes, and which functions it calls.  Effects are expanded
//     interprocedurally later (OrderGraph) so a rule ctor's call to
//     Registry::add() is followed into that body.
//   * the direct effects of each variable's initializer expression and of its
//     destructor.
//
// Indirect calls (function pointers, unresolved virtuals) mark a summary
// opaque so the report can say "possibly incomplete" rather than under-
// approximate silently.
//
//===----------------------------------------------------------------------===//
#include "sioc/Frontend.h"

#include "sioc/Identity.h"

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/ASTTypeTraits.h"
#include "clang/AST/Decl.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/Expr.h"
#include "clang/AST/ExprCXX.h"
#include "clang/AST/ParentMapContext.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Basic/SourceManager.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendActions.h"
#include "clang/Tooling/CommonOptionsParser.h"
#include "clang/Tooling/Tooling.h"

#include "llvm/ADT/StringRef.h"

#include <memory>

using namespace clang;
using namespace clang::tooling;

namespace sioc {
namespace {

/// Clang mangles/attributes the source basename into __GLOBAL__sub_I_<name>.
std::string sourceBase(const SourceManager &SM, SourceLocation L) {
  return tuId(SM.getFilename(L).str());
}

std::string presumedBase(const SourceManager &SM, SourceLocation L) {
  PresumedLoc PL = SM.getPresumedLoc(SM.getExpansionLoc(L));
  if (PL.isInvalid())
    return sourceBase(SM, L);
  return tuId(PL.getFilename());
}

/// True if an initializer expression does not qualify as a constant
/// initializer — the exact predicate Clang codegen uses to decide whether to
/// emit a call inside __GLOBAL__sub_I (CGDecl.cpp).
bool isDynamicInitializer(ASTContext &Ctx, const VarDecl *VD) {
  const Expr *Init = VD->getAnyInitializer();
  if (!Init)
    return false; // no initializer: zero-initialized, ready at load
  return !Init->isConstantInitializer(Ctx, /*ForRef=*/false);
}

/// Walk up the parent chain from an expression that names a variable to decide
/// whether the use is a read or a write.  Handles `x = ...`, `x.m = ...`,
/// `x[i] = ...`, `++x`, `x++`, and compound assignment.  Passing the variable
/// to a function or reading it is a read; mutating through a pointer returned by
/// a function is not modelled and stays a read.
AccessKind classifyAccess(ASTContext &Ctx, const Expr *E) {
  // Strip explicit wrappers around the expression itself.
  auto strip = [](const Expr *X) -> const Expr * {
    while (true) {
      if (auto *ICE = dyn_cast<ImplicitCastExpr>(X)) { X = ICE->getSubExpr(); continue; }
      if (auto *P = dyn_cast<ParenExpr>(X)) { X = P->getSubExpr(); continue; }
      break;
    }
    return X;
  };

  const Stmt *Node = E;
  for (int Depth = 0; Depth < 16 && Node; ++Depth) {
    DynTypedNodeList Parents = Ctx.getParents(*Node);
    if (Parents.empty())
      break;
    const Stmt *Parent = Parents.begin()->get<Stmt>();
    if (!Parent)
      break;

    // Direct assignment: is `Node` the (possibly wrapped) LHS?
    if (const auto *BO = dyn_cast<BinaryOperator>(Parent)) {
      if (BO->isAssignmentOp() || BO->isCompoundAssignmentOp()) {
        // Node is the immediate child of BO here. Compare against the LHS after
        // stripping the wrappers that BO->getLHS() may carry.
        if (strip(BO->getLHS()) == strip(cast<Expr>(Node))) {
          return BO->isCompoundAssignmentOp() ? AccessKind::ReadWrite
                                              : AccessKind::Write;
        }
        // Node is the RHS (or part of it): the variable is only read.
        return AccessKind::Read;
      }
      if (BO->isComparisonOp() || BO->isLogicalOp() || BO->isAdditiveOp() ||
          BO->isMultiplicativeOp() || BO->getOpcode() == BO_Assign)
        return AccessKind::Read;
    }
    if (const auto *UO = dyn_cast<UnaryOperator>(Parent)) {
      if (UO->isIncrementDecrementOp())
        return AccessKind::ReadWrite;
      if (UO->getOpcode() == UO_AddrOf) {
        // &x: if the address escapes we can't track the result; treat as read.
        return AccessKind::Read;
      }
      return AccessKind::Read;
    }
    // A call: the variable is an argument (read) unless the callee is a known
    // mutator, which we do not model.
    if (isa<CallExpr>(Parent))
      return AccessKind::Read;

    // Climb through member/subscript/conditional wrappers so that
    // `g_a.field = v` and `g_arr[i] = v` are seen as writes.
    if (isa<MemberExpr>(Parent) || isa<ArraySubscriptExpr>(Parent) ||
        isa<ParenExpr>(Parent) || isa<ImplicitCastExpr>(Parent) ||
        isa<ConditionalOperator>(Parent) || isa<CXXConstructExpr>(Parent) ||
        isa<InitListExpr>(Parent)) {
      Node = Parent;
      continue;
    }
    break;
  }
  return AccessKind::Read;
}

/// Walks an expression or function body, collecting accesses to file-scope
/// variables and the set of directly-called functions.
class EffectCollector : public RecursiveASTVisitor<EffectCollector> {
public:
  ASTContext &Ctx;
  std::vector<Access> Direct;
  std::vector<std::string> Callees;
  std::vector<std::string> VirtualCallees;
  bool Opaque = false;

  explicit EffectCollector(ASTContext &C) : Ctx(C) {}

  void collect(const Stmt *S) {
    if (S)
      TraverseStmt(const_cast<Stmt *>(S));
  }

  /// Collect effects of a whole function definition: the body *and* any
  /// constructor member-initializers, which live outside getBody().  `R():m(g.v){}`
  /// reads `g` in a CXXCtorInitializer; without this the read is invisible.
  void collectFunction(const FunctionDecl *FD) {
    if (!FD)
      return;
    if (const auto *CD = dyn_cast<CXXConstructorDecl>(FD)) {
      for (const CXXCtorInitializer *CI : CD->inits()) {
        if (!CI->isWritten())
          continue;
        if (const Expr *Init = CI->getInit())
          collect(Init);
      }
    }
    if (FD->hasBody())
      collect(FD->getBody());
  }

  bool VisitDeclRefExpr(DeclRefExpr *DRE) {
    const VarDecl *VD = dyn_cast<VarDecl>(DRE->getDecl());
    if (!VD || !VD->isFileVarDecl())
      return true;
    AccessKind K = classifyAccess(Ctx, DRE);
    Direct.push_back(makeAccess(variableId(Ctx, VD), DRE->getExprLoc(), K));
    return true;
  }

  bool VisitCallExpr(CallExpr *CE) {
    if (const FunctionDecl *FD = CE->getDirectCallee()) {
      if (!FD->isImplicit())
        Callees.push_back(functionId(Ctx, FD));
    } else {
      Opaque = true; // indirect call: target unknown
    }
    return true;
  }

  // `T g;` — the initializer is a CXXConstructExpr.  The interesting accesses
  // (reads of other globals) live in the constructor body, so follow the
  // constructor exactly as if it were a called function.  Without this, a rule
  // module whose constructor reads g_policy would look effect-free.
  bool VisitCXXConstructExpr(CXXConstructExpr *CE) {
    const CXXConstructorDecl *CD = CE->getConstructor();
    if (!CD)
      return true;
    if (CD->isDefaulted() || CD->isImplicit())
      return true;
    if (CD->hasBody()) {
      Callees.push_back(functionId(Ctx, CD));
      return true;
    }
    // No body visible.  A constructor of a type defined in this program but
    // whose body lives in another TU we did not parse is a real blind spot.  A
    // constructor of a library type (e.g. std::string) cannot reference our
    // file-scope globals, so it is not.
    if (!CD->isTrivial() && isProgramLocalProduct(CD))
      Opaque = true;
    return true;
  }

  bool VisitCXXMemberCallExpr(CXXMemberCallExpr *CE) {
    const CXXMethodDecl *MD = CE->getMethodDecl();
    if (!MD)
      return true;
    if (MD->isImplicit())
      return true;
    if (MD->isVirtual()) {
      // Record the called virtual method; OrderGraph expands it to every
      // overrider in the program.  If the static type is final (no possible
      // overrider besides itself), a direct call is exact.
      if (MD->getParent()->hasAttr<FinalAttr>() || MD->hasAttr<FinalAttr>())
        Callees.push_back(functionId(Ctx, MD));
      else
        VirtualCallees.push_back(functionId(Ctx, MD));
    } else {
      Callees.push_back(functionId(Ctx, MD));
    }
    return true;
  }

private:
  /// True if the declaration comes from project source rather than a system or
  /// library header.  A missing body for a project-local function is a real
  /// blind spot; a missing body for a std/ system entity is not.
  bool isProgramLocalProduct(const Decl *D) const {
    const SourceManager &SM = Ctx.getSourceManager();
    SourceLocation L = SM.getExpansionLoc(D->getLocation());
    return L.isValid() && !SM.isInSystemHeader(L);
  }

  Access makeAccess(std::string Id, SourceLocation L, AccessKind K) {
    Access A;
    A.Kind = K;
    A.VarId = std::move(Id);
    const SourceManager &SM = Ctx.getSourceManager();
    PresumedLoc PL = SM.getPresumedLoc(SM.getExpansionLoc(L));
    if (!PL.isInvalid()) {
      A.File = tuId(PL.getFilename());
      A.Line = PL.getLine();
    }
    return A;
  }
};

/// Collects everything the checker needs from one TU.
class TUCollecor : public RecursiveASTVisitor<TUCollecor> {
public:
  ASTContext &Ctx;
  TUModel &TU;
  ProgramModel &P;

  TUCollecor(ASTContext &C, TUModel &T, ProgramModel &Pr)
      : Ctx(C), TU(T), P(Pr) {}

  bool VisitVarDecl(VarDecl *VD) {
    if (!VD->isFileVarDecl() || !VD->isThisDeclarationADefinition())
      return true;

    GlobalVar GV;
    GV.Id = variableId(Ctx, VD);
    if (GV.Id.empty())
      return true;

    GV.DisplayName = VD->getQualifiedNameAsString();
    if (GV.DisplayName.empty())
      GV.DisplayName = VD->getNameAsString();
    GV.TypeName = VD->getType().getAsString();

    const SourceManager &SM = Ctx.getSourceManager();
    GV.TU = presumedBase(SM, VD->getLocation());
    GV.TUPath = SM.getFilename(SM.getExpansionLoc(VD->getLocation())).str();
    PresumedLoc PL = SM.getPresumedLoc(SM.getExpansionLoc(VD->getLocation()));
    if (!PL.isInvalid()) {
      GV.Line = PL.getLine();
      GV.Column = PL.getColumn();
    }

    GV.DynamicInit = isDynamicInitializer(Ctx, VD);
    GV.DynamicDtor = VD->needsDestruction(Ctx) != QualType::DK_none;
    GV.ConstinitEligible = !GV.DynamicInit && !GV.DynamicDtor;

    if (!GV.IsActivated())
      return true;

    // A definition seen twice (e.g. a template static or inline var) must only
    // reserve one activation slot; guard against double-counting.
    if (SeenActivated.count(GV.Id))
      return true;
    SeenActivated.insert(GV.Id);

    TU.ActivationOrder.push_back(GV.Id);
    TU.Globals.push_back(GV.Id);

    // Merge classification: a real definition overrides a prior declaration.
    auto It = P.Vars.find(GV.Id);
    if (It == P.Vars.end())
      P.Vars.emplace(GV.Id, GV);
    else
      It->second = GV; // definition wins

    GlobalVar &Stored = P.Vars[GV.Id];

    // Capture direct initializer effects (only if it has a dynamic init).
    if (Stored.DynamicInit) {
      if (const Expr *Init = VD->getAnyInitializer()) {
        EffectCollector EC(Ctx);
        EC.collect(Init);
        Stored.CtorDirect = std::move(EC.Direct);
        Stored.CtorCalls = std::move(EC.Callees);
        Stored.CtorVirtualCalls = std::move(EC.VirtualCallees);
        Stored.CtorOpaque = EC.Opaque;
      }
    }
    // Capture destructor effects (only if it has a dynamic dtor).
    if (Stored.DynamicDtor) {
      const CXXRecordDecl *RD = VD->getType()->getAsCXXRecordDecl();
      if (RD) {
        const CXXDestructorDecl *DD = RD->getDestructor();
        if (DD && DD->hasBody()) {
          EffectCollector EC(Ctx);
          EC.collectFunction(DD);
          Stored.DtorDirect = std::move(EC.Direct);
          Stored.DtorCalls = std::move(EC.Callees);
          Stored.DtorVirtualCalls = std::move(EC.VirtualCallees);
          Stored.DtorOpaque = EC.Opaque;
        }
      }
    }
    return true;
  }

  // Record a summary for every function definition so ctor -> helper -> global
  // can be resolved interprocedurally.
  bool VisitFunctionDecl(FunctionDecl *FD) {
    if (!FD->hasBody() || FD->isImplicit())
      return true;
    std::string Id = functionId(Ctx, FD);
    if (Id.empty())
      return true;
    FunctionEffects FE;
    FE.Id = Id;
    EffectCollector EC(Ctx);
    EC.collectFunction(FD);
    FE.Direct = EC.Direct;      // copy: still needed below for hot-path marking
    FE.Callees = EC.Callees;
    FE.VirtualCallees = EC.VirtualCallees;
    FE.HasOpaqueCall = EC.Opaque;
    // Register this method as an overrider of each virtual it overrides, so a
    // virtual call expands to all implementations anywhere in the program.
    if (const auto *MD = dyn_cast<CXXMethodDecl>(FD)) {
      if (MD->size_overridden_methods() > 0) {
        for (const CXXMethodDecl *Base : MD->overridden_methods())
          P.Overriders[functionId(Ctx, Base)].push_back(Id);
      }
    }
    // First definition wins; inline definitions are identical across TUs.
    P.Functions.emplace(Id, std::move(FE));

    // Hot-path annotation: any global read from a function carrying
    // [[clang::annotate("sioc::hot")]] is on the data plane, and its fix must
    // not add a guard or branch.
    if (isHotFunction(FD)) {
      for (const Access &A : EC.Direct) {
        if (A.Kind != AccessKind::Read)
          continue;
        P.HotVarIds.insert(A.VarId);
      }
    }
    return true;
  }

private:
  std::set<std::string> SeenActivated;

  /// Does the function (or the statement enclosing an access) carry the hot
  /// annotation?
  static bool isHotFunction(const FunctionDecl *FD) {
    for (const Attr *A : FD->attrs()) {
      if (const auto *Ann = dyn_cast<AnnotateAttr>(A)) {
        llvm::StringRef S = Ann->getAnnotation();
        if (S == "sioc::hot" || S.starts_with("sioc::hot"))
          return true;
      }
    }
    return false;
  }
};

class ProgramConsumer : public ASTConsumer {
public:
  ProgramConsumer(ProgramModel &P, TUModel &T) : P(P), TU(T) {}
  void HandleTranslationUnit(ASTContext &Ctx) override {
    TUCollecor VC(Ctx, TU, P);
    VC.TraverseDecl(Ctx.getTranslationUnitDecl());
  }

private:
  ProgramModel &P;
  TUModel &TU;
};

class ProgramAction : public ASTFrontendAction {
public:
  ProgramAction(ProgramModel &P, TUModel &T) : P(P), TU(T) {}
  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &CI,
                                                 StringRef InFile) override {
    TU.Path = InFile.str();
    TU.Base = tuId(TU.Path);
    return std::make_unique<ProgramConsumer>(P, TU);
  }

private:
  ProgramModel &P;
  TUModel &TU;
};

class ActionFactory : public FrontendActionFactory {
public:
  explicit ActionFactory(ProgramModel &P) : P(P) {}
  std::unique_ptr<FrontendAction> create() override {
    P.TUs.emplace_back();
    return std::make_unique<ProgramAction>(P, P.TUs.back());
  }

private:
  ProgramModel &P;
};

} // namespace

bool buildProgramModel(const FrontendOptions &Opts, ProgramModel &Out,
                       std::string &Err) {
  if (Opts.Sources.empty()) {
    Err = "no source files given";
    return false;
  }
  std::vector<const char *> Argv;
  Argv.push_back("sioc-frontend");
  for (const auto &S : Opts.Sources)
    Argv.push_back(S.c_str());
  Argv.push_back("--");
  for (const auto &A : Opts.CompileArgs)
    Argv.push_back(A.c_str());
  int Argc = (int)Argv.size();

  auto ParserOrErr = CommonOptionsParser::create(Argc, Argv.data(),
                                                 llvm::cl::getGeneralCategory());
  if (!ParserOrErr) {
    Err = llvm::toString(ParserOrErr.takeError());
    return false;
  }
  CommonOptionsParser &Parser = *ParserOrErr;
  ClangTool Tool(Parser.getCompilations(), Parser.getSourcePathList());

  ActionFactory Factory(Out);
  int Rc = Tool.run(&Factory);
  if (Rc != 0) {
    Err = "clang frontend failed (exit " + std::to_string(Rc) + ")";
    return false;
  }
  // Apply hot-path marks once every TU has been parsed (a hot read and the
  // variable's definition may be in different TUs or visit orders).
  for (const std::string &Id : Out.HotVarIds) {
    auto It = Out.Vars.find(Id);
    if (It != Out.Vars.end())
      It->second.HotPath = true;
  }
  return true;
}

} // namespace sioc
