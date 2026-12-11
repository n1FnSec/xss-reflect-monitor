package burp;

import burp.api.montoya.http.message.requests.HttpRequest;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.List;

public final class HitCsvExporter {
   private static final int MAX_EXPORT_BODY = 100000;
   private static final char UTF8_BOM = '\uFEFF';

   private HitCsvExporter() {
   }

   public static void write(File file, List<HitRecord> records) throws IOException {
      BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(file), StandardCharsets.UTF_8));
      try {
         writer.write(UTF8_BOM);
         writer.write("请求方法,URL,原样的请求数据,问题参数");
         writer.newLine();

         for(HitRecord record : records) {
            StringBuilder line = new StringBuilder();
            line.append(csvEscape(record.method)).append(',')
                  .append(csvEscape(record.request == null ? "" : record.request.url())).append(',')
                  .append(csvEscape(rawParams(record.request))).append(',')
                  .append(csvEscape(String.join(" | ", record.paramLines)));
            writer.write(line.toString());
            writer.newLine();
         }
      } catch (Throwable error) {
         try {
            writer.close();
         } catch (Throwable suppressed) {
            error.addSuppressed(suppressed);
         }
         throw error;
      }
      writer.close();
   }

   static String rawParams(HttpRequest request) {
      if (request == null) {
         return "";
      }
      try {
         if ("POST".equalsIgnoreCase(request.method())) {
            String body = request.bodyToString();
            if (body != null && !body.isEmpty()) {
               return body.length() > MAX_EXPORT_BODY
                     ? body.substring(0, MAX_EXPORT_BODY) + "...(truncated)"
                     : body;
            }
         }

         String url = request.url();
         int queryStart = url.indexOf(63);
         if (queryStart < 0 || queryStart == url.length() - 1) {
            return "";
         }
         String query = url.substring(queryStart + 1);
         int fragmentStart = query.indexOf(35);
         return fragmentStart >= 0 ? query.substring(0, fragmentStart) : query;
      } catch (Exception ex) {
         return "";
      }
   }

   static String csvEscape(String value) {
      if (value == null) {
         return "";
      }
      String safe = value;
      if (!value.isEmpty()) {
         char first = value.charAt(0);
         // Neutralise spreadsheet formula injection (=, +, -, @, tab, CR).
         if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
            safe = "'" + value;
         }
      }
      boolean needsQuotes = safe.contains(",") || safe.contains("\"") || safe.contains("\n") || safe.contains("\r");
      return needsQuotes ? "\"" + safe.replace("\"", "\"\"") + "\"" : safe;
   }
}
