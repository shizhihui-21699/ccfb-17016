//===- main.cpp - data plane entry ==*/
#include "policy.h"
#include <cstdio>

int main() {
  std::printf("policy.mode=%d permits_all=%d\n", g_policy.mode,
              g_policy.permits_all());
  g_log.alert("startup");
  return 0;
}
