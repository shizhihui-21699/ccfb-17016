//===- logger.cpp - the logger object's dynamic initializer/destructor ==*/
#include "policy.h"
#include <cstdio>

Logger::Logger() : written(0) {
  std::fprintf(stderr, "[log] constructed\n");
}
Logger::~Logger() {
  std::fprintf(stderr, "[log] destroyed (flushed %d)\n", written);
}
void Logger::alert(const char *rule) {
  ++written;
  std::fprintf(stderr, "[log] alert: %s\n", rule);
}

Logger g_log;
