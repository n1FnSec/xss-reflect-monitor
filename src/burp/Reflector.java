package burp;

import burp.api.montoya.http.message.responses.HttpResponse;
import java.util.ArrayList;
import java.util.List;

// Reflection matching: does a parameter value (or an encoded variant) appear
// in the response body, and which parameters are confirmed.
final class Reflector {

   private Reflector() {
   }

   // Try the decoded value, the raw value, URL-encoded and HTML-escaped variants.
   static int findReflection(String body, String decoded, String raw) {
      if (decoded == null || decoded.isEmpty()) {
         return -1;
      }
      int pos = TextCodec.indexOfBounded(body, decoded);
      if (pos >= 0) {
         return pos;
      }
      if (!raw.equals(decoded)) {
         pos = TextCodec.indexOfBounded(body, raw);
         if (pos >= 0) {
            return pos;
         }
      }
      String urlEncoded = TextCodec.urlEncode(decoded);
      if (!urlEncoded.equals(raw) && !urlEncoded.equals(decoded)) {
         pos = TextCodec.indexOfBounded(body, urlEncoded);
         if (pos >= 0) {
            return pos;
         }
      }
      String escaped = TextCodec.htmlEscape(decoded);
      if (!escaped.equals(decoded)) {
         pos = TextCodec.indexOfBounded(body, escaped);
         if (pos >= 0) {
            return pos;
         }
      }
      String unescaped = TextCodec.htmlUnescape(decoded);
      if (!unescaped.equals(decoded)) {
         pos = TextCodec.indexOfBounded(body, unescaped);
         if (pos >= 0) {
            return pos;
         }
      }
      return -1;
   }

   // Full modified values (original + suffix) for every hit parameter.
   static List<String> modifiedValues(List<RequestInspector.Param> params, String suffix) {
      ArrayList<String> values = new ArrayList<>();
      if (params == null || suffix == null) {
         return values;
      }
      for(RequestInspector.Param p : params) {
         String base = p.value == null ? "" : p.value;
         values.add(base + suffix);
      }
      return values;
   }

   // One boolean per value: did THAT value show up in the response body?
   static boolean[] reflectedEach(HttpResponse response, List<String> values) {
      boolean[] result = new boolean[values == null ? 0 : values.size()];
      if (response == null || values == null || values.isEmpty()) {
         return result;
      }
      String body = TextCodec.decodeBody(response.body().getBytes(), response.headerValue("Content-Type"));
      if (body == null || body.isEmpty()) {
         return result;
      }
      for(int i = 0; i < values.size(); ++i) {
         String value = values.get(i);
         if (value == null || value.isEmpty()) {
            continue;
         }
         if (TextCodec.indexOfBounded(body, value) >= 0) {
            result[i] = true;
            continue;
         }
         String urlEncoded = TextCodec.urlEncode(value);
         if (!urlEncoded.equals(value) && TextCodec.indexOfBounded(body, urlEncoded) >= 0) {
            result[i] = true;
            continue;
         }
         String escaped = TextCodec.htmlEscape(value);
         if (!escaped.equals(value) && TextCodec.indexOfBounded(body, escaped) >= 0) {
            result[i] = true;
         }
      }
      return result;
   }

   static boolean reflectsModified(HttpResponse response, List<String> values) {
      for(boolean hit : reflectedEach(response, values)) {
         if (hit) {
            return true;
         }
      }
      return false;
   }
}
