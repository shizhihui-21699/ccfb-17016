#include "cfg.h"
#include <cstdio>
Rule::Rule() : mode(g_cfg.mode) {}   // reads a constinit global: always safe
Rule::~Rule() {}
Rule g_rule;
