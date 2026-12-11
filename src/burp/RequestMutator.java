package burp;

import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import java.util.ArrayList;
import java.util.List;

// Builds modified requests for the verify / escape stages.
final class RequestMutator {

   private RequestMutator() {
   }

   // Append a suffix to every hit parameter value. Returns null when nothing can be modified.
   static HttpRequest withVerifySuffix(HttpRequest request, List<RequestInspector.Param> params, String suffix) {
      if (request == null || params == null || params.isEmpty() || suffix == null || suffix.isEmpty()) {
         return null;
      }
      ArrayList<HttpParameter> updated = new ArrayList<>();
      for(RequestInspector.Param p : params) {
         String base = p.value == null ? "" : p.value;
         updated.add(parameterOf(p.name, base + suffix, paramTypeOf(p.type)));
      }
      try {
         return updated.isEmpty() ? null : request.withUpdatedParameters(updated);
      } catch (Exception ex) {
         return null;
      }
   }

   static HttpParameter buildParam(String name, String value, String type) {
      return parameterOf(name, value, paramTypeOf(type));
   }

   private static HttpParameterType paramTypeOf(String type) {
      if (type == null) {
         return null;
      }
      if ("URL".equalsIgnoreCase(type)) {
         return HttpParameterType.URL;
      }
      if ("BODY".equalsIgnoreCase(type)) {
         return HttpParameterType.BODY;
      }
      if ("COOKIE".equalsIgnoreCase(type)) {
         return HttpParameterType.COOKIE;
      }
      if ("JSON".equalsIgnoreCase(type)) {
         return HttpParameterType.JSON;
      }
      return null;
   }

   private static HttpParameter parameterOf(String name, String value, HttpParameterType type) {
      return HttpParameter.parameter(name, value, type == null ? HttpParameterType.URL : type);
   }
}
