package burp;

import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;

// Decides whether a response is worth inspecting, and labels its type.
// All rules about Content-Type, script paths, JSON/XML/CSS/binary live here.
final class ResponseClassifier {

   private static final int SNIFF_BYTES = 1024;
   private static final Map<String, String> SCRIPT_EXT = Map.ofEntries(
         Map.entry("php", "PHP"), Map.entry("php3", "PHP"), Map.entry("php4", "PHP"),
         Map.entry("php5", "PHP"), Map.entry("php7", "PHP"), Map.entry("phtml", "PHP"),
         Map.entry("phps", "PHP"), Map.entry("pht", "PHP"),
         Map.entry("asp", "ASP"), Map.entry("aspx", "ASP"), Map.entry("ashx", "ASP"),
         Map.entry("asmx", "ASP"), Map.entry("asa", "ASP"),
         Map.entry("jsp", "JSP"), Map.entry("jspx", "JSP"), Map.entry("jspf", "JSP"),
         Map.entry("do", "JSP"), Map.entry("action", "JSP"), Map.entry("jspa", "JSP"));

   private ResponseClassifier() {
   }

   static String pathOf(HttpRequest request) {
      String path = request.pathWithoutQuery();
      if (path != null && !path.isEmpty()) {
         int q = path.indexOf(63);
         return q >= 0 ? path.substring(0, q) : path;
      }
      return "/";
   }

   static boolean rejectByHeader(HttpRequest request, HttpResponse response) {
      String ct = TextCodec.safeLower(response.headerValue("Content-Type"));
      MimeType mime = response.mimeType();

      // Plain XML cannot execute scripts in a browser: exclude it on both script and non-script paths.
      // SVG (image/svg+xml) and XHTML (*xhtml*) stay eligible because they can execute scripts.
      // JSON is excluded by sniffing the actual response body in RequestInspector.inspect(),
      // not by Content-Type: script paths frequently serve JSON with a misleading type.
      if (ct.contains("xml") && !ct.contains("svg") && !ct.contains("html")) {
         return true;
      }
      if (scriptExtOf(pathOf(request)) != null) {
         return isBinaryResponse(mime, ct);
      }
      return !ct.contains("css") ? isBinaryResponse(mime, ct) : true;
   }

   static String declaredType(HttpRequest request, HttpResponse response) {
      String ct = TextCodec.safeLower(response.headerValue("Content-Type"));
      MimeType mime = response.mimeType();
      String scriptType = scriptExtOf(pathOf(request));
      if (scriptType != null) {
         return scriptType;
      }
      if (ct.contains("svg")) {
         return "SVG";
      }
      if (mime != MimeType.HTML && !ct.contains("html")) {
         if (mime != MimeType.SCRIPT
               && !ct.contains("javascript")
               && !ct.contains("ecmascript")
               && !ct.contains("module")) {
            // Plain XML is rejected upstream; XHTML is already handled as HTML above.
            return null;
         }
         return "JS";
      }
      return "HTML";
   }

   // Sniff a type from the body prefix when headers do not declare one.
   static String sniffType(byte[] body) {
      if (body == null || body.length == 0) {
         return null;
      }
      int limit = Math.min(body.length, SNIFF_BYTES);
      int offset = 0;
      if (limit >= 3
            && (body[0] & 255) == 239
            && (body[1] & 255) == 187
            && (body[2] & 255) == 191) {
         offset = 3;
      }
      String head = new String(body, offset, limit - offset, StandardCharsets.ISO_8859_1);
      int skip = 0;
      while (skip < head.length() && Character.isWhitespace(head.charAt(skip))) {
         ++skip;
      }
      String lower = head.substring(skip).toLowerCase(Locale.ROOT);

      if (lower.startsWith("<!doctype html")
            || lower.startsWith("<html")
            || lower.startsWith("<head")
            || lower.startsWith("<body")
            || lower.startsWith("<script")) {
         return "HTML";
      }
      if (lower.startsWith("<svg")) {
         return "SVG";
      }
      if (lower.startsWith("<?xml")) {
         String probe = lower.length() > 512 ? lower.substring(0, 512) : lower;
         return probe.contains("<html") ? "HTML" : null;
      }
      return null;
   }

   // True only when the WHOLE trimmed body is a single JSON object/array.
   // JSONP (callback({...})) and JS assignments (var x = {...}) deliberately do NOT qualify.
   static boolean isJsonBody(String body) {
      if (body == null) {
         return false;
      }
      int start = 0;
      int end = body.length();
      while (start < end) {
         char c = body.charAt(start);
         if (c == '\uFEFF' || Character.isWhitespace(c)) {
            ++start;
         } else {
            break;
         }
      }
      if (start >= end) {
         return false;
      }
      char open = body.charAt(start);
      if (open != '{' && open != '[') {
         return false;
      }

      boolean inString = false;
      boolean escaped = false;
      int depth = 0;
      for(int i = start; i < end; ++i) {
         char c = body.charAt(i);
         if (inString) {
            if (escaped) {
               escaped = false;
            } else if (c == '\\') {
               escaped = true;
            } else if (c == '"') {
               inString = false;
            }
            continue;
         }
         if (c == '"') {
            inString = true;
         } else if (c == '{' || c == '[') {
            ++depth;
         } else if (c == '}' || c == ']') {
            --depth;
            if (depth == 0) {
               if (open == '{' && c != '}') {
                  return false;
               }
               if (open == '[' && c != ']') {
                  return false;
               }
               for(int j = i + 1; j < end; ++j) {
                  char tail = body.charAt(j);
                  if (tail != '\uFEFF' && !Character.isWhitespace(tail)) {
                     return false;
                  }
               }
               return true;
            }
            if (depth < 0) {
               return false;
            }
         }
      }
      return false;
   }

   static String scriptExtOf(String path) {
      if (path == null || path.isEmpty()) {
         return null;
      }
      for(String segment : path.split("/")) {
         if (segment.isEmpty()) {
            continue;
         }
         int semi = segment.indexOf(59);
         String clean = semi >= 0 ? segment.substring(0, semi) : segment;
         int dot = clean.lastIndexOf(46);
         if (dot >= 0 && dot != clean.length() - 1) {
            String type = SCRIPT_EXT.get(clean.substring(dot + 1).toLowerCase(Locale.ROOT));
            if (type != null) {
               return type;
            }
         }
      }
      return null;
   }

   private static boolean isBinaryResponse(MimeType mime, String ct) {
      if (ct.contains("svg")) {
         return false;
      }
      switch (mime) {
         case IMAGE_JPEG:
         case IMAGE_GIF:
         case IMAGE_PNG:
         case IMAGE_BMP:
         case IMAGE_TIFF:
         case SOUND:
         case VIDEO:
         case APPLICATION_FLASH:
         case FONT_WOFF:
         case FONT_WOFF2:
            return true;
         default:
            return ct.startsWith("image/")
                  || ct.startsWith("audio/")
                  || ct.startsWith("video/")
                  || ct.startsWith("font/")
                  || ct.contains("octet-stream")
                  || ct.contains("pdf")
                  || ct.contains("zip")
                  || ct.contains("gzip")
                  || ct.contains("compressed")
                  || ct.contains("msdownload")
                  || ct.contains("shockwave")
                  || ct.contains("vnd.ms-");
      }
   }
}
