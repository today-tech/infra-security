/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.cas.web.authentication;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.regex.Pattern;

import infra.context.ConfigurableApplicationContext;
import infra.context.support.GenericXmlApplicationContext;
import infra.security.cas.ServiceProperties;
import infra.security.cas.authentication.ServiceAuthenticationDetails;
import infra.security.web.util.UrlUtils;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 */
public class DefaultServiceAuthenticationDetailsTests {

  private DefaultServiceAuthenticationDetails details;

  private MockRequest request;

  private Pattern artifactPattern;

  private String casServiceUrl;

  private ConfigurableApplicationContext context;

  @BeforeEach
  public void setUp() {
    this.casServiceUrl = "https://localhost:8443/j_infra_security_cas";
    this.request = new MockRequest();
    this.request.setScheme("https");
    this.request.setServerName("localhost");
    this.request.setServerPort(8443);
    this.request.setRequestURI("/cas-sample/secure/");
    this.artifactPattern = DefaultServiceAuthenticationDetails
            .createArtifactPattern(ServiceProperties.DEFAULT_CAS_ARTIFACT_PARAMETER);
  }

  @AfterEach
  public void cleanup() {
    if (this.context != null) {
      this.context.close();
    }
  }

  @Test
  public void getServiceUrlNullQuery() throws Exception {
    this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, new MockServerHttpExchange(request), this.artifactPattern);
    assertThat(this.details.getServiceUrl()).isEqualTo(UrlUtils.buildFullRequestUrl(new MockServerHttpExchange(request)));
  }

  @Test
  public void getServiceUrlTicketOnlyParam() throws Exception {
    this.request.setQueryString("ticket=123");
    this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, new MockServerHttpExchange(request), this.artifactPattern);
    String serviceUrl = this.details.getServiceUrl();
    this.request.setQueryString(null);
    assertThat(serviceUrl).isEqualTo(UrlUtils.buildFullRequestUrl(new MockServerHttpExchange(request)));
  }

  @Test
  public void getServiceUrlTicketFirstMultiParam() throws Exception {
    this.request.setQueryString("ticket=123&other=value");
    this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, new MockServerHttpExchange(request), this.artifactPattern);
    String serviceUrl = this.details.getServiceUrl();
    this.request.setQueryString("other=value");
    assertThat(serviceUrl).isEqualTo(UrlUtils.buildFullRequestUrl(new MockServerHttpExchange(request)));
  }

  @Test
  public void getServiceUrlTicketLastMultiParam() throws Exception {
    this.request.setQueryString("other=value&ticket=123");
    this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, new MockServerHttpExchange(request), this.artifactPattern);
    String serviceUrl = this.details.getServiceUrl();
    this.request.setQueryString("other=value");
    assertThat(serviceUrl).isEqualTo(UrlUtils.buildFullRequestUrl(new MockServerHttpExchange(request)));
  }

  @Test
  public void getServiceUrlTicketMiddleMultiParam() throws Exception {
    this.request.setQueryString("other=value&ticket=123&last=this");
    this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, new MockServerHttpExchange(request), this.artifactPattern);
    String serviceUrl = this.details.getServiceUrl();
    this.request.setQueryString("other=value&last=this");
    assertThat(serviceUrl).isEqualTo(UrlUtils.buildFullRequestUrl(new MockServerHttpExchange(request)));
  }

  @Test
  public void getServiceUrlDoesNotUseHostHeader() throws Exception {
    this.casServiceUrl = "https://example.com/j_infra_security_cas";
    this.request.setServerName("evil.com");
    this.details = new DefaultServiceAuthenticationDetails(this.casServiceUrl, new MockServerHttpExchange(request), this.artifactPattern);
    assertThat(this.details.getServiceUrl()).isEqualTo("https://example.com/cas-sample/secure/");
  }

  @Test
  public void getServiceUrlDoesNotUseHostHeaderExplicit() {
    this.casServiceUrl = "https://example.com/j_infra_security_cas";
    this.request.setServerName("evil.com");
    ServiceAuthenticationDetails details = loadServiceAuthenticationDetails(
            "defaultserviceauthenticationdetails-explicit.xml");
    assertThat(details.getServiceUrl()).isEqualTo("https://example.com/cas-sample/secure/");
  }

  private ServiceAuthenticationDetails loadServiceAuthenticationDetails(String resourceName) {
    this.context = new GenericXmlApplicationContext(getClass(), resourceName);
    ServiceAuthenticationDetailsSource source = this.context.getBean(ServiceAuthenticationDetailsSource.class);
    return source.buildDetails(new MockServerHttpExchange(request));
  }

}
