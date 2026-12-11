package burp;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

// Extracts candidate parameters from a request: query string, Montoya-parsed
// body/cookie/JSON params, and a regex fallback for raw JSON bodies.
final class ParamCollector {

   private static final int MAX_REQUEST_BODY = 1000000;
   private static final Pattern JSON_PAIR =
         Pattern.compile("\"([A-Za-z0-9_\\-.\\u4e00-\\u9fa5]{1,64})\"\\s*:\\s*\"([^\"]{1,300})\"");

   private ParamCollector() {
   }

   static String endpointKey(HttpRequest request, List<RequestInspector.Param> params) {
      String host = request.httpService() == null ? "?" : String.valueOf(request.httpService().host());
      ArrayList<String> names = new ArrayList<>(params.size());
      for(RequestInspector.Param p : params) {
         names.add(p.name);
      }
      Collections.sort(names);

      StringBuilder key = new StringBuilder(64);
      key.append(request.method()).append('|').append(host).append('|').append(ResponseClassifier.pathOf(request));
      for(String name : names) {
         key.append('|').append(name);
      }
      return key.toString();
   }

   static List<RequestInspector.Param> collectParams(HttpRequest request) {
      ArrayList<RequestInspector.Param> params = new ArrayList<>();
      HashSet<String> seen = new HashSet<>();

      for(RequestInspector.Param p : parseQuery(request.url())) {
         if (seen.add(p.name + "\u0000" + p.value)) {
            params.add(p);
         }
      }

      try {
         for(ParsedHttpParameter parsed : request.parameters()) {
            HttpParameterType type = parsed.type();
            if (type != HttpParameterType.URL && parsed.name() != null) {
               if (seen.add(parsed.name() + "\u0000" + parsed.value())) {
                  params.add(new RequestInspector.Param(
                        parsed.name(), parsed.value(), type == null ? "?" : type.name()));
               }
            }
         }
      } catch (Exception ignore) {
         // Montoya could not parse the body; regex fallback below still applies.
      }

      if (params.isEmpty()) {
         if (request.body() != null && request.body().length() > MAX_REQUEST_BODY) {
            return params;
         }
         String body = request.bodyToString();
         if (body != null && !body.isEmpty()) {
            Matcher matcher = JSON_PAIR.matcher(body);
            while (matcher.find()) {
               params.add(new RequestInspector.Param(matcher.group(1), matcher.group(2), "JSON"));
            }
         }
      }
      return params;
   }

   static List<RequestInspector.Param> parseQuery(String url) {
      ArrayList<RequestInspector.Param> params = new ArrayList<>();
      if (url == null) {
         return params;
      }
      int q = url.indexOf(63);
      if (q < 0 || q == url.length() - 1) {
         return params;
      }
      String query = url.substring(q + 1);
      int hash = query.indexOf(35);
      if (hash >= 0) {
         query = query.substring(0, hash);
      }
      for(String pair : query.split("&")) {
         if (pair.isEmpty()) {
            continue;
         }
         int eq = pair.indexOf(61);
         String name = eq < 0 ? pair : pair.substring(0, eq);
         String value = eq < 0 ? "" : pair.substring(eq + 1);
         if (!name.isEmpty()) {
            params.add(new RequestInspector.Param(TextCodec.urlDecode(name), value, "URL"));
         }
      }
      return params;
   }
}
