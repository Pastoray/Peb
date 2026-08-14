#include "peb/router.hpp"
#include "peb/file_utils.hpp"

HttpResponse Router::route(const HttpRequest& req) const
{
  bool path_exists = (get_routes_.find(req.path) != get_routes_.end() ||
                      post_routes_.find(req.path) != post_routes_.end());
  if (!path_exists)
    return HttpResponse::make_404();
  if (req.method == "GET")
  {
    auto it = get_routes_.find(req.path);
    if (it != get_routes_.end())
      return it->second(req);
  }
  else if (req.method == "POST")
  {
    auto it = post_routes_.find(req.path);
    if (it != post_routes_.end())
      return it->second(req);
  }

  HttpResponse res;
  res.set_status(405, "Method Not Allowed");
  res.set_body("<h1>405 Method Not Allowed</h1>", "text/html");
  return res;
}

HttpResponse Router::serve_static_file(const std::string& path) const
{
  if (!FileUtils::is_path_safe(path))
  {
    return HttpResponse::make_404();
  }

  std::string request_path = (path == "/") ? "/index.html" : path;
  std::string full_path = static_root_ + request_path;

  auto contents = FileUtils::read_file(full_path);
  if (!contents)
  {
    return HttpResponse::make_404();
  }

  HttpResponse res;
  res.set_body(*contents, FileUtils::get_mime_type(full_path));
  return res;
}
