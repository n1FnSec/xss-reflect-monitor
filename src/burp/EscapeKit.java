package burp;

import burp.api.montoya.http.message.responses.HttpResponse;

// Closure detection and escape-payload construction for the escape test.
final class EscapeKit {

   static final String DOUBLE_QUOTE = "双引号";
   static final String SINGLE_QUOTE = "单引号";
   static final String ANGLE_BRACKET = "尖括号";
   static final String BACKTICK = "反引号";
   static final String NO_CLOSURE = "无闭合";

   private EscapeKit() {
   }

   static String bodyText(HttpResponse response) {
      if (response == null) {
         return "";
      }
      String text = TextCodec.decodeBody(response.body().getBytes(), response.headerValue("Content-Type"));
      return text == null ? "" : text;
   }

   // Look at the characters immediately around the reflected value to infer
   // which delimiter wraps it. Returns null when the value is not found.
   static String closureOf(String body, String value) {
      if (body == null || value == null || value.isEmpty()) {
         return null;
      }
      int pos = TextCodec.indexOfBounded(body, value);
      if (pos < 0) {
         String escaped = TextCodec.htmlEscape(value);
         if (!escaped.equals(value)) {
            pos = TextCodec.indexOfBounded(body, escaped);
         }
      }
      if (pos < 0) {
         return null;
      }
      int end = pos + value.length();
      char before = pos > 0 ? body.charAt(pos - 1) : 0;
      char after = end < body.length() ? body.charAt(end) : 0;

      if (before == '"' && after == '"') {
         return DOUBLE_QUOTE;
      }
      if (before == '\'' && after == '\'') {
         return SINGLE_QUOTE;
      }
      if (before == '>' && after == '<') {
         return ANGLE_BRACKET;
      }
      if (before == '`') {
         return BACKTICK;
      }
      return NO_CLOSURE;
   }

   // Break out of the detected closure and emit a unique marker tag.
   static String escapePayload(String value, String closure, String marker) {
      String base = value == null ? "" : value;
      if (DOUBLE_QUOTE.equals(closure)) {
         return base + "\"><" + marker + ">";
      }
      if (SINGLE_QUOTE.equals(closure)) {
         return base + "'><" + marker + ">";
      }
      if (ANGLE_BRACKET.equals(closure)) {
         return "\"><" + marker + ">";
      }
      if (BACKTICK.equals(closure)) {
         return base + "`;<" + marker + ">";
      }
      return "<" + marker + ">";
   }

   // True only when the marker survives as a RAW tag ("<marker>" literally present).
   // Entity-encoded output (&lt;marker&gt;) is NOT an escape.
   static boolean escapedRaw(HttpResponse response, String marker) {
      if (response == null || marker == null || marker.isEmpty()) {
         return false;
      }
      String body = bodyText(response);
      if (body.isEmpty()) {
         return false;
      }
      return body.contains("<" + marker + ">") || body.contains("</" + marker + ">");
   }
}
