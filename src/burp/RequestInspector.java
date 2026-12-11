package burp;

import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

// Orchestrates one inspection: gate -> type -> JSON -> reflection matching.
// Classification, parameter extraction, encoding and escape helpers live in
// dedicated classes; only the facades actually used by the UI are kept here.
public final class RequestInspector {

   private static final Result NO_HIT_RESULT;
   private static final Result TOO_LARGE_RESULT;
   private static final Result NOT_TARGET_RESULT;
   private static final Set<String> BORING;

   private RequestInspector() {
   }

   static {
      NO_HIT_RESULT = new Result(Status.NO_HIT, null, null);
      TOO_LARGE_RESULT = new Result(Status.TOO_LARGE, null, null);
      NOT_TARGET_RESULT = new Result(Status.NOT_TARGET, null, null);
      BORING = Set.of("null", "undefined", "true", "false", "NaN");
   }

   public static Result inspect(HttpRequest request, HttpResponse response, List<Param> params,
                                int minLen, boolean withCookie, int maxBody) {
      if (!"GET".equalsIgnoreCase(request.method()) && !"POST".equalsIgnoreCase(request.method())) {
         return NO_HIT_RESULT;
      }
      if (ResponseClassifier.rejectByHeader(request, response)) {
         return NOT_TARGET_RESULT;
      }

      byte[] body;
      try {
         body = response.body().getBytes();
      } catch (Exception ex) {
         return NO_HIT_RESULT;
      }
      if (body.length == 0) {
         return NO_HIT_RESULT;
      }
      if (body.length > maxBody) {
         return TOO_LARGE_RESULT;
      }

      String type = ResponseClassifier.declaredType(request, response);
      if (type == null) {
         type = ResponseClassifier.sniffType(body);
         if (type == null) {
            return NOT_TARGET_RESULT;
         }
      }
      // JS reflection needs a script-loading context plus context-specific escaping
      // to become executable XSS; too many false positives, so skip this type entirely.
      if ("JS".equals(type)) {
         return NOT_TARGET_RESULT;
      }

      String text = TextCodec.decodeBody(body, response.headerValue("Content-Type"));
      if (ResponseClassifier.isJsonBody(text)) {
         return NOT_TARGET_RESULT;
      }
      if (text == null || text.isEmpty()) {
         return NO_HIT_RESULT;
      }

      ArrayList<Param> hits = new ArrayList<>();
      for(Param param : params) {
         if (param.value == null || (!withCookie && "COOKIE".equals(param.type))) {
            continue;
         }
         String raw = param.value.trim();
         String decoded = TextCodec.urlDecode(raw);
         int effectiveMin = TextCodec.hasNonAscii(decoded) ? Math.min(minLen, 2) : minLen;
         if (decoded.length() < effectiveMin || BORING.contains(decoded.toLowerCase())) {
            continue;
         }

         int pos = Reflector.findReflection(text, decoded, raw);
         if (pos < 0) {
            // Some targets serve GB18030 pages; retry with that decoding before giving up.
            String gb = TextCodec.urlDecodeCharset(raw, "GB18030");
            if (!gb.equals(decoded)) {
               pos = Reflector.findReflection(text, gb, raw);
            }
         }
         if (pos >= 0) {
            hits.add(new Param(param.name, decoded, param.type));
         }
      }
      return hits.isEmpty() ? NO_HIT_RESULT : new Result(Status.HIT, hits, type);
   }

   // ---- facades used by XssPanel / HitCsvExporter ----

   public static boolean rejectByHeader(HttpRequest request, HttpResponse response) {
      return ResponseClassifier.rejectByHeader(request, response);
   }

   public static String pathOf(HttpRequest request) {
      return ResponseClassifier.pathOf(request);
   }

   static List<Param> collectParams(HttpRequest request) {
      return ParamCollector.collectParams(request);
   }

   public static String endpointKey(HttpRequest request, List<Param> params) {
      return ParamCollector.endpointKey(request, params);
   }

   public static HttpRequest withVerifySuffix(HttpRequest request, List<Param> params, String suffix) {
      return RequestMutator.withVerifySuffix(request, params, suffix);
   }

   public static List<String> modifiedValues(List<Param> params, String suffix) {
      return Reflector.modifiedValues(params, suffix);
   }

   public static boolean[] reflectedEach(HttpResponse response, List<String> values) {
      return Reflector.reflectedEach(response, values);
   }

   public static String bodyText(HttpResponse response) {
      return EscapeKit.bodyText(response);
   }

   public static String closureOf(String body, String value) {
      return EscapeKit.closureOf(body, value);
   }

   public static String escapePayload(String value, String closure, String marker) {
      return EscapeKit.escapePayload(value, closure, marker);
   }

   public static boolean escapedRaw(HttpResponse response, String marker) {
      return EscapeKit.escapedRaw(response, marker);
   }

   public static HttpParameter buildParam(String name, String value, String type) {
      return RequestMutator.buildParam(name, value, type);
   }

   public static enum Status {
      NOT_TARGET,
      TOO_LARGE,
      NO_HIT,
      HIT
   }

   public static final class Result {
      public final Status status;
      public final List<Param> hits;
      public final String type;

      private Result(Status status, List<Param> hits, String type) {
         this.status = status;
         this.hits = hits;
         this.type = type;
      }
   }

   public static final class Param {
      public final String name;
      public final String value;
      public final String type;

      public Param(String name, String value, String type) {
         this.name = name;
         this.value = value;
         this.type = type;
      }
   }
}
