//===- policy.cpp - the policy object's dynamic initializer ==*/
#include "policy.h"
#include <cstdio>

Policy::Policy() : mode(1), max_flows(100000) {
  // Reads local config; in a normal boot this runs before any rule registers.
  std::fprintf(stderr, "[policy] constructed: mode=%d\n", mode);
}
Policy::~Policy() {}

Policy g_policy;
