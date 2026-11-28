//===- registry.cpp - rule registration ==*/
#include "policy.h"
#include <cstdio>

static int g_registered = 0;

void Registry::add(const char *name) {
  // Reading g_policy here is reachable from RuleA's ctor via Registry::add.
  std::fprintf(stderr, "[registry] add %s (policy mode=%d, registered=%d)\n",
               name, g_policy.mode, g_registered);
  ++g_registered;
}
