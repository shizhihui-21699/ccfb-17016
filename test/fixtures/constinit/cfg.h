#pragma once
struct Config { int mode; int max_flows; };   // trivially destructible aggregate
// constinit: constant initializer, evaluated at compile time, zero runtime cost.
inline constinit Config g_cfg{1, 100000};

struct Rule { int mode; Rule(); ~Rule(); };
extern Rule g_rule;
