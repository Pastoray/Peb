#pragma once
#include <chrono>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>

// Every server binary in this project logs from many threads at once
// (worker threads, reactor threads, the health-check thread, ...).
// Plain std::cout << from multiple threads with no synchronization can
// interleave mid-line under real concurrent load, corrupting output --
// this is a genuine bug, not a style preference. Logger fixes it with a
// single mutex around each log line, and adds what an operator actually
// needs to make sense of a busy server: a timestamp, severity, which
// component said it, and which thread.
enum class LogLevel
{
  debug,
  info,
  warn,
  error
};

class Logger
{
public:
  static void log(
    LogLevel level, const std::string& component, const std::string& message)
  {
    std::ostream& out = (level == LogLevel::error || level == LogLevel::warn)
                          ? std::cerr
                          : std::cout;
    std::lock_guard<std::mutex> lock(mutex());
    out << timestamp() << " [" << level_str(level) << "] [" << component << "] "
        << "(tid " << thread_id_str() << ") " << message << "\n";
  }

  static void debug(const std::string& component, const std::string& message)
  {
    log(LogLevel::debug, component, message);
  }
  static void info(const std::string& component, const std::string& message)
  {
    log(LogLevel::info, component, message);
  }
  static void warn(const std::string& component, const std::string& message)
  {
    log(LogLevel::warn, component, message);
  }
  static void error(const std::string& component, const std::string& message)
  {
    log(LogLevel::error, component, message);
  }

private:
  static std::mutex& mutex()
  {
    static std::mutex m;
    return m;
  }

  static const char* level_str(LogLevel level)
  {
    switch (level)
    {
      case LogLevel::debug:
        return "DEBUG";
      case LogLevel::info:
        return "INFO";
      case LogLevel::warn:
        return "WARN";
      case LogLevel::error:
        return "ERROR";
    }
    return "????";
  }

  static std::string timestamp()
  {
    using namespace std::chrono;
    auto now = system_clock::now();
    auto time_t_now = system_clock::to_time_t(now);
    auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;

    std::ostringstream ss;
    ss << std::put_time(std::gmtime(&time_t_now), "%Y-%m-%dT%H:%M:%S");
    ss << '.' << std::setfill('0') << std::setw(3) << ms.count() << 'Z';
    return ss.str();
  }

  static std::string thread_id_str()
  {
    std::ostringstream ss;
    ss << std::this_thread::get_id();
    return ss.str();
  }
};
