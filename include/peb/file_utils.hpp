#pragma once
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_map>

namespace FileUtils
{

  inline std::string get_mime_type(const std::string& path)
  {
    static const std::unordered_map<std::string, std::string> mime_types = {
      { ".html", "text/html" },
      { ".htm", "text/html" },
      { ".css", "text/css" },
      { ".js", "application/javascript" },
      { ".json", "application/json" },
      { ".png", "image/png" },
      { ".jpg", "image/jpeg" },
      { ".jpeg", "image/jpeg" },
      { ".gif", "image/gif" },
      { ".svg", "image/svg+xml" },
      { ".txt", "text/plain" },
      { ".ico", "image/x-icon" },
    };

    auto dot_pos = path.find_last_of('.');
    if (dot_pos == std::string::npos)
      return "application/octet-stream";

    std::string ext = path.substr(dot_pos);
    auto it = mime_types.find(ext);
    return it != mime_types.end() ? it->second : "application/octet-stream";
  }

  // Reads a file's full contents. Returns std::nullopt if it can't be opened.
  inline std::optional<std::string> read_file(const std::string& full_path)
  {
    std::ifstream file(full_path, std::ios::binary);
    if (!file)
      return std::nullopt;

    std::ostringstream ss;
    ss << file.rdbuf();
    return ss.str();
  }

  // Prevents "../../etc/passwd" style path traversal attacks by rejecting
  // any path containing "..".
  inline bool is_path_safe(const std::string& path)
  {
    return path.find("..") == std::string::npos;
  }

} // namespace FileUtils
