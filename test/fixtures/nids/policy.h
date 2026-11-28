//===- policy.h - global security policy singleton (the thing that must be ready) ==*/
#pragma once

struct Policy {
  int mode;             // 0 == default-permit (the fail-open state)
  int max_flows;
  Policy();
  ~Policy();
  bool permits_all() const { return mode == 0; }
};

// The singleton whose early-read caused the boot-time fail-open.
extern Policy g_policy;

// The logger whose early-destruction lost the last alerts.
struct Logger {
  int written;
  Logger();
  ~Logger();
  void alert(const char *rule);
};
extern Logger g_log;

// Rule registry: rule module constructors call this to register.
struct Registry {
  static void add(const char *name);
};
