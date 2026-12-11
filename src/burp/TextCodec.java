package burp;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

// Encoding/decoding helpers. Split out of RequestInspector so body decoding,
// URL codecs and entity escapes live in one place.
final class TextCodec {

   private TextCodec() {
   }

   static String urlDecode(String value) {
      return urlDecodeCharset(value, "UTF-8");
   }

   static String urlDecodeCharset(String value, String charset) {
      if (value == null) {
         return "";
      }
      try {
         return URLDecoder.decode(value, Charset.forName(charset));
      } catch (Exception ex) {
         return value;
      }
   }

   static String decodeBody(byte[] bytes, String contentType) {
      if (bytes == null) {
         return "";
      }
      String charset = charsetOf(contentType);
      if (charset != null) {
         try {
            return new String(bytes, Charset.forName(charset));
         } catch (Exception ex) {
            // fall through to UTF-8 / GB18030 probing
         }
      }

      String utf8 = new String(bytes, StandardCharsets.UTF_8);
      if (utf8.indexOf(65533) < 0) {
         return utf8;
      }
      try {
         return new String(bytes, Charset.forName("GB18030"));
      } catch (Exception ex) {
         return utf8;
      }
   }

   static String charsetOf(String contentType) {
      if (contentType == null) {
         return null;
      }
      int idx = contentType.toLowerCase().indexOf("charset=");
      if (idx < 0) {
         return null;
      }
      String charset = contentType.substring(idx + 8).trim();
      int semi = charset.indexOf(59);
      if (semi >= 0) {
         charset = charset.substring(0, semi);
      }
      charset = charset.trim().replace("\"", "").replace("'", "");
      return charset.isEmpty() ? null : charset;
   }

   static boolean hasNonAscii(String value) {
      for(int i = 0; i < value.length(); ++i) {
         if (value.charAt(i) > 127) {
            return true;
         }
      }
      return false;
   }

   static String urlEncode(String value) {
      try {
         return URLEncoder.encode(value, StandardCharsets.UTF_8);
      } catch (Exception ex) {
         return value;
      }
   }

   static String htmlEscape(String value) {
      return value.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;");
   }

   static String htmlUnescape(String value) {
      return value.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&apos;", "'")
            .replace("&amp;", "&");
   }

   static String safeLower(String value) {
      return value == null ? "" : value.toLowerCase();
   }

   // Find value in haystack, but require it not to be glued to another word
   // character on either side. Prevents "id=1" matching inside "id=12".
   static int indexOfBounded(String haystack, String needle) {
      if (needle == null || needle.isEmpty() || haystack.length() < needle.length()) {
         return -1;
      }
      int len = needle.length();
      for(int from = 0; from <= haystack.length() - len; from = from + 1) {
         int pos = haystack.indexOf(needle, from);
         if (pos < 0) {
            return -1;
         }
         boolean leftOk = pos == 0 || !isWordChar(haystack.charAt(pos - 1));
         boolean rightOk = pos + len >= haystack.length() || !isWordChar(haystack.charAt(pos + len));
         if (leftOk && rightOk) {
            return pos;
         }
         from = pos;
      }
      return -1;
   }

   private static boolean isWordChar(char c) {
      return c >= 'a' && c <= 'z'
            || c >= 'A' && c <= 'Z'
            || c >= '0' && c <= '9'
            || c == '_' || c == '-' || c == '%';
   }
}
