package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class BurpExtender implements BurpExtension {
   public void initialize(MontoyaApi api) {
      api.extension().setName("XSS Reflect Monitor");
      XssPanel panel = new XssPanel(api);
      api.userInterface().registerSuiteTab("XSS反射", panel);
      api.proxy().registerResponseHandler(panel);
      api.logging().logToOutput("[XSS Reflect] loaded, tab = XSS反射");
   }
}
