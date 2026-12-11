package burp;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.util.List;

public final class HitRecord {
   public static final int VERIFY_NONE = 0;
   public static final int VERIFY_CONFIRMED = 1;
   public static final int VERIFY_NO_REFLECT = 2;

   public static final int ESCAPE_NONE = 0;
   public static final int ESCAPE_OK = 1;
   public static final int ESCAPE_FAIL = 2;

   public final String method;
   public final String host;
   public final String path;
   public final String type;
   public final String source;
   public final HttpRequest request;
   public final HttpResponse response;
   public final List<String> paramLines;
   public final List<RequestInspector.Param> hitParams;

   public volatile int verifyStatus = VERIFY_NONE;
   public volatile String verifyDetail = "";
   public volatile int escapeStatus = ESCAPE_NONE;
   public volatile String escapeDetail = "";

   public HitRecord(String method, String host, String path, String type, String source,
                    HttpRequest request, HttpResponse response, List<String> paramLines,
                    List<RequestInspector.Param> hitParams) {
      this.method = method;
      this.host = host;
      this.path = path;
      this.type = type;
      this.source = source;
      this.request = request;
      this.response = response;
      this.paramLines = paramLines;
      this.hitParams = hitParams;
   }

   public boolean isConfirmed() {
      return this.verifyStatus == VERIFY_CONFIRMED;
   }

   public boolean isEscaped() {
      return this.escapeStatus == ESCAPE_OK;
   }

   public String paramText() {
      return String.join("\n", this.paramLines);
   }

   public int rowHeight(int lineHeight) {
      int lines = this.paramLines.size()
            + (this.verifyDetail.isEmpty() ? 0 : 1)
            + (this.escapeDetail.isEmpty() ? 0 : 1);
      return Math.max(lineHeight + 8, Math.max(1, lines) * lineHeight + 8);
   }

   public String detailText() {
      StringBuilder text = new StringBuilder();
      if (!this.verifyDetail.isEmpty()) {
         text.append("[回显] ").append(this.verifyDetail);
      }
      if (!this.escapeDetail.isEmpty()) {
         if (text.length() > 0) {
            text.append('\n');
         }
         text.append("[逃逸] ").append(this.escapeDetail);
      }
      return text.toString();
   }

   // Display index is supplied by the view so it always matches the current row order
   // (rows get removed after verification, which would desync a stored sequence).
   public Object[] toRow(int displaySeq) {
      return new Object[]{displaySeq, this.method, this.host, this.path, this.paramText()};
   }
}
