package burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.ClipboardOwner;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.UIManager;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableCellRenderer;

public class XssPanel extends JPanel implements ProxyResponseHandler {
   private static final int MAX_HISTORY_SCAN = 20000;
   private static final int MAX_BODY_BYTES = 2097152;
   private static final int PROGRESS_STEP = 200;
   private static final int COL_PARAMS = 4;
   private static final int STATUS_THROTTLE_MS = 120;
   private static final int MAX_CELL_CHARS = 2000;
   private static final int MAX_DEDUP_ENTRIES = 200000;
   private static final String ESCAPE_MARKER_PREFIX = "ESC";
   private static final Color CONFIRMED_BG = new Color(255, 255, 153);
   private static final Color ESCAPED_BG = new Color(255, 199, 206);
   private static final Color ESCAPED_FG = new Color(156, 0, 6);

   private final MontoyaApi api;
   private final DefaultTableModel model;
   private final JTable table;
   private final JCheckBox liveBox = new JCheckBox("实时监控新流量", true);
   private final JCheckBox cookieBox = new JCheckBox("包含 Cookie 参数", false);
   private final JSpinner minLenSpinner = new JSpinner(new SpinnerNumberModel(3, 1, 32, 1));
   private final JLabel statusLabel = new JLabel("就绪");
   private final HttpRequestEditor requestEditor;
   private final HttpResponseEditor responseEditor;
   private volatile int minLenCache = 3;
   private volatile boolean withCookieCache = false;
   private final List<HitRecord> rows = new ArrayList<>();
   private long lastStatusMs = 0L;
   private final Set<String> scannedEndpoints = ConcurrentHashMap.newKeySet();
   private final Set<String> shownHits = ConcurrentHashMap.newKeySet();
   private final AtomicInteger analyzed = new AtomicInteger();
   private final AtomicInteger skippedLarge = new AtomicInteger();
   private final AtomicInteger skippedDup = new AtomicInteger();
   private final AtomicBoolean cancelScan = new AtomicBoolean(false);
   private volatile boolean scanning = false;
   private JButton scanBtn;
   private JButton verifyBtn;
   private final AtomicBoolean cancelVerify = new AtomicBoolean(false);
   private volatile boolean verifying = false;
   private JButton escapeBtn;
   private final AtomicBoolean cancelEscape = new AtomicBoolean(false);
   private volatile boolean escaping = false;

   public XssPanel(MontoyaApi api) {
      this.api = api;
      this.setLayout(new BorderLayout());
      this.requestEditor = api.userInterface().createHttpRequestEditor(new EditorOptions[]{EditorOptions.READ_ONLY});
      this.responseEditor = api.userInterface().createHttpResponseEditor(new EditorOptions[]{EditorOptions.READ_ONLY});
      this.model = new DefaultTableModel(new Object[]{"#", "方法", "主机", "路径", "命中参数"}, 0) {
         public boolean isCellEditable(int row, int col) {
            return false;
         }
      };
      this.table = new JTable(this.model);
      this.table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
      this.table.setRowHeight(this.table.getFontMetrics(this.table.getFont()).getHeight() + 8);

      int[] columnWidths = new int[]{50, 60, 180, 300, 520};
      for(int col = 0; col < columnWidths.length; ++col) {
         this.table.getColumnModel().getColumn(col).setPreferredWidth(columnWidths[col]);
      }
      for(int col = 0; col < this.table.getColumnModel().getColumnCount(); ++col) {
         this.table.getColumnModel().getColumn(col).setCellRenderer(new HitRowRenderer());
      }

      this.installMouseActions();
      this.minLenCache = ((Number)this.minLenSpinner.getValue()).intValue();
      this.minLenSpinner.addChangeListener((e) -> this.minLenCache = ((Number)this.minLenSpinner.getValue()).intValue());
      this.withCookieCache = this.cookieBox.isSelected();
      this.cookieBox.addItemListener((e) -> this.withCookieCache = this.cookieBox.isSelected());

      this.add(this.buildToolbar(), BorderLayout.NORTH);
      this.add(this.buildContent(), BorderLayout.CENTER);
      this.add(this.buildStatusBar(), BorderLayout.SOUTH);
   }

   private JPanel buildToolbar() {
      JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));

      this.scanBtn = new JButton("扫描历史流量");
      this.scanBtn.addActionListener((e) -> this.onScanButton());
      this.verifyBtn = new JButton("一键验证回显");
      this.verifyBtn.addActionListener((e) -> this.onVerifyButton());
      this.escapeBtn = new JButton("逃逸测试");
      this.escapeBtn.addActionListener((e) -> this.onEscapeButton());
      JButton clearBtn = new JButton("清空");
      clearBtn.addActionListener((e) -> this.clearResults());
      JButton exportBtn = new JButton("导出 CSV");
      exportBtn.addActionListener((e) -> this.exportCsv());

      toolbar.add(this.scanBtn);
      toolbar.add(this.verifyBtn);
      toolbar.add(this.escapeBtn);
      toolbar.add(clearBtn);
      toolbar.add(exportBtn);
      toolbar.add(new JLabel("|"));
      toolbar.add(this.liveBox);
      toolbar.add(this.cookieBox);
      toolbar.add(new JLabel("参数值最短长度:"));
      toolbar.add(this.minLenSpinner);
      return toolbar;
   }

   private JComponent buildContent() {
      JScrollPane tableScroll = new JScrollPane(this.table);
      JPanel requestPanel = this.wrapWithTitle("请求 (Request)", this.requestEditor.uiComponent());
      JPanel responsePanel = this.wrapWithTitle("响应 (Response)", this.responseEditor.uiComponent());

      JSplitPane editorSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, requestPanel, responsePanel);
      editorSplit.setResizeWeight(0.5);
      editorSplit.setDividerLocation(250);
      editorSplit.setContinuousLayout(true);

      JSplitPane mainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, tableScroll, editorSplit);
      mainSplit.setResizeWeight(0.58);
      mainSplit.setDividerLocation(640);
      mainSplit.setContinuousLayout(true);
      return mainSplit;
   }

   private JPanel wrapWithTitle(String title, Component content) {
      JPanel panel = new JPanel(new BorderLayout());
      JLabel label = new JLabel("  " + title);
      label.setOpaque(true);
      Color background = UIManager.getColor("Panel.background");
      label.setBackground(background == null ? new Color(15855592) : background);
      label.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
      panel.add(label, BorderLayout.NORTH);
      panel.add(content, BorderLayout.CENTER);
      return panel;
   }

   private JPanel buildStatusBar() {
      JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
      bar.add(this.statusLabel);
      return bar;
   }

   private void installMouseActions() {
      final JPopupMenu popup = new JPopupMenu();

      JMenuItem repeaterItem = new JMenuItem("发送原始请求到 Repeater");
      repeaterItem.addActionListener((e) -> this.sendSelectedToRepeater());
      popup.add(repeaterItem);

      JMenuItem copyItem = new JMenuItem("复制 URL");
      copyItem.addActionListener((e) -> {
         HitRecord record = this.selectedRecord();
         if (record != null && record.request != null) {
            this.copyToClipboard(record.request.url());
         }
      });
      popup.add(copyItem);

      this.table.addMouseListener(new MouseAdapter() {
         public void mouseClicked(MouseEvent e) {
            if (e.getClickCount() == 2 && SwingUtilities.isLeftMouseButton(e)) {
               int row = XssPanel.this.table.rowAtPoint(e.getPoint());
               if (row >= 0) {
                  XssPanel.this.table.setRowSelectionInterval(row, row);
                  XssPanel.this.showDetail(row);
               }
            }
         }

         public void mousePressed(MouseEvent e) {
            this.maybePopup(e, popup);
         }

         public void mouseReleased(MouseEvent e) {
            this.maybePopup(e, popup);
         }

         private void maybePopup(MouseEvent e, JPopupMenu menu) {
            if (e.isPopupTrigger()) {
               int row = XssPanel.this.table.rowAtPoint(e.getPoint());
               if (row >= 0) {
                  XssPanel.this.table.setRowSelectionInterval(row, row);
                  menu.show(XssPanel.this.table, e.getX(), e.getY());
               }
            }
         }
      });
   }

   private void showDetail(int rowIndex) {
      if (rowIndex < 0 || rowIndex >= this.rows.size()) {
         return;
      }
      HitRecord record = this.rows.get(rowIndex);
      try {
         if (record.request != null) {
            this.requestEditor.setRequest(record.request);
         }
         if (record.response != null) {
            this.responseEditor.setResponse(record.response);
         }
         this.statusLabel.setText(labelText("当前查看: " + record.method + " " + record.host + record.path
               + "  命中 " + record.paramLines.size() + " 个参数"));
      } catch (Exception ex) {
         this.api.logging().logToError("showDetail failed: " + ex.getMessage());
      }
   }

   private static String labelText(String text) {
      if (text == null) {
         return "";
      }
      return text.trim().regionMatches(true, 0, "<html", 0, 5)
            ? text.replace('<', '＜').replace('>', '＞')
            : text;
   }

   private HitRecord selectedRecord() {
      int row = this.table.getSelectedRow();
      return row >= 0 && row < this.rows.size() ? this.rows.get(row) : null;
   }

   private void copyToClipboard(String text) {
      Toolkit.getDefaultToolkit().getSystemClipboard()
            .setContents(new StringSelection(text == null ? "" : text), (ClipboardOwner)null);
      this.statusLabel.setText("已复制到剪贴板");
   }

   private void sendSelectedToRepeater() {
      HitRecord record = this.selectedRecord();
      if (record == null || record.request == null) {
         return;
      }
      try {
         String tabName = "XSS-" + record.path;
         this.api.repeater().sendToRepeater(record.request,
               tabName.length() > 40 ? tabName.substring(0, 40) : tabName);
      } catch (Exception ex) {
         this.api.logging().logToError("sendToRepeater failed: " + ex.getMessage());
      }
   }

   private void onEscapeButton() {
      if (this.escaping) {
         this.cancelEscape.set(true);
         this.statusLabel.setText("正在停止逃逸测试...");
         return;
      }

      final List<HitRecord> snapshot = new ArrayList<>(this.rows);
      final List<HitRecord> confirmed = new ArrayList<>();
      for(HitRecord record : snapshot) {
         if (record.verifyStatus == HitRecord.VERIFY_CONFIRMED
               && record.request != null
               && record.hitParams != null
               && !record.hitParams.isEmpty()) {
            confirmed.add(record);
         }
      }
      if (confirmed.isEmpty()) {
         JOptionPane.showMessageDialog(this, "没有已确认回显（标黄）的数据可逃逸测试", "提示", JOptionPane.INFORMATION_MESSAGE);
         return;
      }

      this.escaping = true;
      this.cancelEscape.set(false);
      this.escapeBtn.setText("停止逃逸测试");
      this.statusLabel.setText("正在逃逸测试 " + confirmed.size() + " 条...");

      (new BatchTask(this.escapeBtn, "逃逸测试") {
         protected int[] executeWork() {
            int escapedRows = 0;
            int failedRows = 0;
            int skipped = 0;

            for(HitRecord record : confirmed) {
               if (XssPanel.this.cancelEscape.get()) {
                  break;
               }
               StringBuilder detail = new StringBuilder();
               int escapedParams = 0;
               String responseBody = RequestInspector.bodyText(record.response);

               for(RequestInspector.Param param : record.hitParams) {
                  if (XssPanel.this.cancelEscape.get()) {
                     break;
                  }
                  try {
                     String marker = ESCAPE_MARKER_PREFIX + XssPanel.this.randomSuffix();
                     String closure = RequestInspector.closureOf(responseBody, param.value);
                     if (closure == null) {
                        closure = EscapeKit.NO_CLOSURE;
                     }
                     String payload = RequestInspector.escapePayload(param.value, closure, marker);

                     List<HttpParameter> params = new ArrayList<>();
                     params.add(RequestInspector.buildParam(param.name, payload, param.type));
                     HttpRequest modified = record.request.withUpdatedParameters(params);
                     if (modified == null) {
                        detail.append(param.name).append("[跳过] ");
                        continue;
                     }

                     HttpRequestResponse exchange = XssPanel.this.api.http().sendRequest(modified);
                     HttpResponse response = exchange == null ? null : exchange.response();
                     boolean escaped = RequestInspector.escapedRaw(response, marker);
                     if (escaped) {
                        detail.append(param.name).append("[").append(closure).append("]✔ ");
                        ++escapedParams;
                     }
                  } catch (Exception ex) {
                     detail.append(param.name).append("[失败]");
                     ++skipped;
                  }
               }

               record.escapeStatus = escapedParams > 0 ? HitRecord.ESCAPE_OK : HitRecord.ESCAPE_FAIL;
               record.escapeDetail = detail.toString();
               if (escapedParams > 0) {
                  ++escapedRows;
               } else {
                  ++failedRows;
               }
            }
            return new int[]{escapedRows, failedRows, skipped};
         }

         protected void onDone(int[] stats) {
            XssPanel.this.escaping = false;
            XssPanel.this.model.fireTableDataChanged();
            XssPanel.this.refreshRowHeights();
            XssPanel.this.statusLabel.setText("逃逸测试完成"
                  + (XssPanel.this.cancelEscape.get() ? "（已手动停止）" : "")
                  + "：逃逸成功 " + stats[0] + " 条（已标红），失败 " + stats[1] + " 条，跳过 " + stats[2] + " 条");
         }
      }).execute();
   }

   private String randomSuffix() {
      return String.valueOf(java.util.concurrent.ThreadLocalRandom.current().nextInt(10000000, 100000000));
   }

   // Shared skeleton for scan / verify / escape: run work off the EDT, restore the
   // button, then hand the stats back on the EDT. Subclasses supply executeWork() + onDone().
   private abstract class BatchTask extends SwingWorker<int[], Void> {
      private final JButton button;
      private final String idleText;

      BatchTask(JButton button, String idleText) {
         this.button = button;
         this.idleText = idleText;
      }

      protected final int[] doInBackground() {
         return this.executeWork();
      }

      protected final void done() {
         this.button.setText(this.idleText);
         try {
            this.onDone(this.get());
         } catch (Exception ex) {
            XssPanel.this.statusLabel.setText("任务异常: " + ex.getMessage());
         }
      }

      protected abstract int[] executeWork();

      protected abstract void onDone(int[] stats) throws Exception;
   }

   // Recompute every row height in one pass.
   private void refreshRowHeights() {
      int lineHeight = this.table.getFontMetrics(this.table.getFont()).getHeight() + 2;
      for(int i = 0; i < this.rows.size() && i < this.model.getRowCount(); ++i) {
         this.table.setRowHeight(i, this.rows.get(i).rowHeight(lineHeight));
      }
   }

   private void onVerifyButton() {
      if (this.verifying) {
         this.cancelVerify.set(true);
         this.statusLabel.setText("正在停止验证...");
         return;
      }

      final List<HitRecord> snapshot = new ArrayList<>(this.rows);
      if (snapshot.isEmpty()) {
         JOptionPane.showMessageDialog(this, "没有命中数据可验证", "提示", JOptionPane.INFORMATION_MESSAGE);
         return;
      }

      this.verifying = true;
      this.cancelVerify.set(false);
      this.verifyBtn.setText("停止验证");
      this.statusLabel.setText("正在验证回显 " + snapshot.size() + " 条...");

      (new BatchTask(this.verifyBtn, "一键验证回显") {
         protected int[] executeWork() {
            int confirmedCount = 0;
            int failedCount = 0;
            int skipped = 0;

            for(HitRecord record : snapshot) {
               if (XssPanel.this.cancelVerify.get()) {
                  break;
               }
               if (record.request == null || record.hitParams == null || record.hitParams.isEmpty()) {
                  ++skipped;
                  continue;
               }
               try {
                  String suffix = XssPanel.this.randomSuffix();
                  HttpRequest modified = RequestInspector.withVerifySuffix(record.request, record.hitParams, suffix);
                  if (modified == null) {
                     ++skipped;
                     continue;
                  }

                  List<String> expectedValues = RequestInspector.modifiedValues(record.hitParams, suffix);
                  HttpRequestResponse exchange = XssPanel.this.api.http().sendRequest(modified);
                  HttpResponse response = exchange == null ? null : exchange.response();
                  boolean[] reflected = RequestInspector.reflectedEach(response, expectedValues);

                  StringBuilder detail = new StringBuilder();
                  int reflectedCount = 0;
                  for(int i = 0; i < reflected.length && i < record.hitParams.size(); ++i) {
                     if (reflected[i]) {
                        ++reflectedCount;
                        detail.append(record.hitParams.get(i).name).append("✔ ");
                     }
                  }

                  boolean anyReflected = reflectedCount > 0;
                  record.verifyStatus = anyReflected ? HitRecord.VERIFY_CONFIRMED : HitRecord.VERIFY_NO_REFLECT;
                  record.verifyDetail = anyReflected ? "(" + suffix + ") " + detail : "";
                  // A fresh echo check invalidates any earlier escape verdict (new random value).
                  record.escapeStatus = HitRecord.ESCAPE_NONE;
                  record.escapeDetail = "";
                  if (anyReflected) {
                     ++confirmedCount;
                  } else {
                     ++failedCount;
                  }
               } catch (Exception ex) {
                  record.verifyStatus = HitRecord.VERIFY_NO_REFLECT;
                  record.verifyDetail = "验证发包失败: " + ex.getMessage();
                  ++skipped;
               }
            }
            return new int[]{confirmedCount, failedCount, skipped};
         }

         protected void onDone(int[] stats) {
            XssPanel.this.verifying = false;
            int removed = 0;
            for(int i = XssPanel.this.rows.size() - 1; i >= 0; --i) {
               if (XssPanel.this.rows.get(i).verifyStatus == HitRecord.VERIFY_NO_REFLECT) {
                  XssPanel.this.rows.remove(i);
                  ++removed;
               }
            }
            XssPanel.this.rebuildTable();
            XssPanel.this.statusLabel.setText("验证完成"
                  + (XssPanel.this.cancelVerify.get() ? "（已手动停止）" : "")
                  + "：确认回显 " + stats[0] + " 条（已标黄），已移除未回显 " + removed + " 条，跳过 " + stats[2] + " 条");
         }
      }).execute();
   }

   private void onScanButton() {
      if (this.scanning) {
         this.cancelScan.set(true);
         this.statusLabel.setText("正在停止扫描...");
         return;
      }

      this.scanning = true;
      this.cancelScan.set(false);
      this.scanBtn.setText("停止扫描");
      this.statusLabel.setText("正在扫描 Proxy 历史流量...");

      (new BatchTask(this.scanBtn, "扫描历史流量") {
         protected int[] executeWork() {
            List<ProxyHttpRequestResponse> history = XssPanel.this.api.proxy().history();
            int total = history.size();
            int startIndex = Math.max(0, total - MAX_HISTORY_SCAN);
            int toProcess = total - startIndex;
            int hitCount = 0;
            int processed = 0;

            for(int i = total - 1; i >= startIndex && !XssPanel.this.cancelScan.get(); --i) {
               try {
                  ProxyHttpRequestResponse entry = history.get(i);
                  HttpRequest request = entry.finalRequest();
                  HttpResponse response = entry.response();
                  if (request != null && response != null && XssPanel.this.analyzeOne(request, response, "历史")) {
                     ++hitCount;
                  }
               } catch (Exception ex) {
                  XssPanel.this.api.logging().logToError("scan history entry failed: " + ex.getMessage());
               }

               ++processed;
               if (processed % PROGRESS_STEP == 0) {
                  final int current = processed;
                  SwingUtilities.invokeLater(() -> XssPanel.this.statusLabel.setText(
                        "扫描中 " + current + " / " + toProcess + " 条，已命中 " + XssPanel.this.rows.size() + " 组"));
               }
            }
            return new int[]{total, hitCount, processed};
         }

         protected void onDone(int[] stats) {
            XssPanel.this.scanning = false;
            String stopped = XssPanel.this.cancelScan.get() ? "（已手动停止）" : "";
            XssPanel.this.statusLabel.setText("扫描完成" + stopped
                  + "：历史共 " + stats[0] + " 条，处理 " + stats[2] + " 条，命中 " + XssPanel.this.rows.size() + " 组"
                  + XssPanel.this.skipSummary() + "。双击任意行查看报文");
         }
      }).execute();
   }

   private String skipSummary() {
      int large = this.skippedLarge.get();
      int dup = this.skippedDup.get();
      return large == 0 && dup == 0
            ? ""
            : " | 跳过超大响应 " + large + " 条、已扫描过的接口 " + dup + " 条";
   }

   private boolean analyzeOne(HttpRequest request, HttpResponse response, String source) {
      if (this.scannedEndpoints.size() > MAX_DEDUP_ENTRIES) {
         this.scannedEndpoints.clear();
      }
      if (this.shownHits.size() > MAX_DEDUP_ENTRIES) {
         this.shownHits.clear();
      }

      if (RequestInspector.rejectByHeader(request, response)) {
         return false;
      }

      List<RequestInspector.Param> params;
      try {
         params = RequestInspector.collectParams(request);
      } catch (Exception ex) {
         this.api.logging().logToError("collectParams failed: " + ex.getMessage());
         return false;
      }
      if (params.isEmpty()) {
         return false;
      }

      // One analysis per endpoint signature (method|host|path|param names).
      // Different values on the same signature are intentionally not re-scanned.
      if (!this.scannedEndpoints.add(RequestInspector.endpointKey(request, params))) {
         this.skippedDup.incrementAndGet();
         return false;
      }

      RequestInspector.Result result;
      try {
         result = RequestInspector.inspect(request, response, params, this.minLenCache, this.withCookieCache, MAX_BODY_BYTES);
      } catch (Exception ex) {
         this.api.logging().logToError("inspect failed: " + ex.getMessage());
         return false;
      }

      switch (result.status) {
         case TOO_LARGE:
            this.skippedLarge.incrementAndGet();
            return false;
         case HIT:
            this.analyzed.incrementAndGet();
            this.addRecord(request, response, result, source, result.type);
            return true;
         case NO_HIT:
            this.analyzed.incrementAndGet();
            return false;
         default:
            return false;
      }
   }

   private void addRecord(HttpRequest request, HttpResponse response, RequestInspector.Result result, String source, String type) {
      String host = request.httpService() == null ? "?" : String.valueOf(request.httpService().host());
      String path = RequestInspector.pathOf(request);

      ArrayList<String> paramLines = new ArrayList<>();
      for(RequestInspector.Param param : result.hits) {
         paramLines.add(param.name + " = " + param.value);
      }

      ArrayList<String> sortedLines = new ArrayList<>(paramLines);
      Collections.sort(sortedLines);
      String dedupKey = request.method() + "|" + host + "|" + path + "|" + String.join(";", sortedLines);

      if (!this.shownHits.add(dedupKey)) {
         return;
      }
      SwingUtilities.invokeLater(() -> {
         int lineHeight = this.table.getFontMetrics(this.table.getFont()).getHeight() + 2;
         HitRecord record = new HitRecord(request.method(), host, path, type, source,
               request, response, paramLines, new ArrayList<>(result.hits));
         this.rows.add(record);
         int rowIndex = this.model.getRowCount();
         this.model.addRow(record.toRow(rowIndex + 1));
         this.table.setRowHeight(rowIndex, record.rowHeight(lineHeight));
         this.throttleStatus();
      });
   }

   private void rebuildTable() {
      this.model.setRowCount(0);
      int lineHeight = this.table.getFontMetrics(this.table.getFont()).getHeight() + 2;
      for(int i = 0; i < this.rows.size(); ++i) {
         HitRecord record = this.rows.get(i);
         this.model.addRow(new Object[]{i + 1, record.method, record.host, record.path, record.paramText()});
         this.table.setRowHeight(i, record.rowHeight(lineHeight));
      }
   }

   private void throttleStatus() {
      long now = System.currentTimeMillis();
      if (now - this.lastStatusMs >= STATUS_THROTTLE_MS) {
         this.lastStatusMs = now;
         this.statusLabel.setText("命中 " + this.rows.size() + " 组 | 已分析 "
               + this.analyzed.get() + " 个目标类型响应。双击行查看报文");
      }
   }

   private void clearResults() {
      this.rows.clear();
      this.scannedEndpoints.clear();
      this.shownHits.clear();
      this.analyzed.set(0);
      this.skippedLarge.set(0);
      this.skippedDup.set(0);
      this.model.setRowCount(0);
      this.statusLabel.setText("已清空");
   }

   private void exportCsv() {
      if (this.rows.isEmpty()) {
         JOptionPane.showMessageDialog(this, "没有数据可导出", "提示", JOptionPane.INFORMATION_MESSAGE);
         return;
      }
      JFileChooser chooser = new JFileChooser();
      chooser.setSelectedFile(new File("xss_reflect_result.csv"));
      if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
         return;
      }
      File file = chooser.getSelectedFile();
      try {
         HitCsvExporter.write(file, this.rows);
         this.statusLabel.setText("已导出: " + file.getAbsolutePath());
      } catch (Exception ex) {
         JOptionPane.showMessageDialog(this, "导出失败: " + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
      }
   }

   public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse response) {
      if (this.liveBox.isSelected()) {
         try {
            HttpRequest request = response.request();
            if (request != null) {
               this.analyzeOne(request, response, "实时");
            }
         } catch (Exception ex) {
            this.api.logging().logToError("live analyze failed: " + ex.getMessage());
         }
      }
      return ProxyResponseReceivedAction.continueWith(response);
   }

   public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse response) {
      return ProxyResponseToBeSentAction.continueWith(response);
   }

   private final class HitRowRenderer extends javax.swing.table.DefaultTableCellRenderer {
      private final ParamCellRenderer paramRenderer = new ParamCellRenderer();

      public Component getTableCellRendererComponent(JTable table, Object value, boolean selected, boolean focus, int row, int col) {
         HitRecord record = row >= 0 && row < XssPanel.this.rows.size() ? XssPanel.this.rows.get(row) : null;

         Component component;
         if (col == COL_PARAMS) {
            Object cellValue = value;
            if (record != null && !record.detailText().isEmpty()) {
               cellValue = String.valueOf(value) + "\n" + record.detailText();
            }
            component = this.paramRenderer.getTableCellRendererComponent(table, cellValue, selected, focus, row, col);
         } else {
            component = super.getTableCellRendererComponent(table, value, selected, focus, row, col);
         }

         if (!selected && record != null && record.isEscaped()) {
            component.setBackground(ESCAPED_BG);
            component.setForeground(ESCAPED_FG);
         } else if (!selected && record != null && record.isConfirmed()) {
            component.setBackground(CONFIRMED_BG);
            component.setForeground(table.getForeground());
         } else if (!selected) {
            component.setBackground(table.getBackground());
            component.setForeground(table.getForeground());
         }
         return component;
      }
   }

   private static final class ParamCellRenderer extends JTextArea implements TableCellRenderer {
      ParamCellRenderer() {
         this.setLineWrap(false);
         this.setOpaque(true);
         this.setBorder(BorderFactory.createEmptyBorder(3, 5, 3, 5));
      }

      public Component getTableCellRendererComponent(JTable table, Object value, boolean selected, boolean focus, int row, int col) {
         this.setFont(table.getFont());
         String text = value == null ? "" : value.toString();
         if (text.length() > MAX_CELL_CHARS) {
            text = text.substring(0, MAX_CELL_CHARS) + " ...";
         }
         this.setText(text);

         if (selected) {
            this.setBackground(table.getSelectionBackground());
            this.setForeground(table.getSelectionForeground());
         } else {
            this.setBackground(table.getBackground());
            this.setForeground(table.getForeground());
         }
         return this;
      }
   }
}
