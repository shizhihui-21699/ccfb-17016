//===- rule.cpp - a detection rule module that auto-registers via a global ctor ==*/
#include "policy.h"
#include <cstdio>

struct RuleA {
  RuleA() {
    // Reads the policy DURING ITS OWN CONSTRUCTION.  If g_policy's dynamic
    // initializer has not run yet, mode is the zero-initialized 0 ==
    // default-permit, and the rule silently disables itself: the boot-time
    // fail-open.
    if (g_policy.permits_all())
      std::fprintf(stderr, "[ruleA] policy is default-permit: FAIL-OPEN\n");
    Registry::add("ruleA");
  }
  ~RuleA() {
    // Late shutdown: writes an alert while the logger may already be gone.
    g_log.alert("ruleA-shutdown");
  }
};

RuleA g_ruleA;
