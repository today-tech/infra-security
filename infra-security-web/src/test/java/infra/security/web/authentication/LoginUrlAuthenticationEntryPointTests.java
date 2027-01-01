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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web.authentication;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import infra.security.web.PortMapperImpl;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.web.TestMockHttpRequests.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests {@link LoginUrlAuthenticationEntryPoint}.
 *
 * @author Ben Alex
 * @author colin sampaleanu
 */
public class LoginUrlAuthenticationEntryPointTests {

  @Test
  void absoluteLoginRedirectIncludesContextPathWithAndWithoutHttpsRewrite() throws Exception {
    LoginUrlAuthenticationEntryPoint entryPoint = new LoginUrlAuthenticationEntryPoint("/login");
    entryPoint.setFavorRelativeUris(false);
    MockServerHttpExchange exchange = get("http://example.org/app/private").buildContext("/app");
    entryPoint.commence(exchange, null);
    assertThat(exchange.getResponse().getRedirectedUrl()).isEqualTo("http://example.org/app/login");
    entryPoint.setForceHttps(true);
    exchange = get("http://example.org/app/private").buildContext("/app");
    entryPoint.commence(exchange, null);
    assertThat(exchange.getResponse().getRedirectedUrl()).isEqualTo("https://example.org/app/login");
  }

  @Test
  public void testDetectsMissingLoginFormUrl() {
    assertThatIllegalArgumentException().isThrownBy(() -> new LoginUrlAuthenticationEntryPoint(null));
  }

  @Test
  public void testDetectsMissingPortMapper() {
    LoginUrlAuthenticationEntryPoint ep = new LoginUrlAuthenticationEntryPoint("/login");
    assertThatIllegalArgumentException().isThrownBy(() -> ep.setPortMapper(null));
  }

  @Test
  public void testGettersSetters() {
    LoginUrlAuthenticationEntryPoint ep = new LoginUrlAuthenticationEntryPoint("/hello");
    ep.setPortMapper(new PortMapperImpl());
    assertThat(ep.getLoginFormUrl()).isEqualTo("/hello");
    assertThat(ep.getPortMapper() != null).isTrue();
    ep.setForceHttps(false);
    assertThat(ep.isForceHttps()).isFalse();
    ep.setForceHttps(true);
    assertThat(ep.isForceHttps()).isTrue();
    assertThat(ep.isUseForward()).isFalse();
    ep.setUseForward(true);
    assertThat(ep.isUseForward()).isTrue();
  }

  @Test
  public void testHttpsOperationFromOriginalHttpUrl() throws Exception {
    MockRequest request = get("http://127.0.0.1/bigWebApp/some_path").build();
    MockResponse response = new MockResponse();
    PortMapperImpl portMapper = new PortMapperImpl();
    LoginUrlAuthenticationEntryPoint ep = new LoginUrlAuthenticationEntryPoint("/bigWebApp/hello");
    ep.setPortMapper(portMapper);
    ep.setForceHttps(true);
    ep.afterPropertiesSet();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("https://127.0.0.1/bigWebApp/hello");
    request.setServerPort(8080);
    response = new MockResponse();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("https://127.0.0.1:8443/bigWebApp/hello");
    // Now test an unusual custom HTTP:HTTPS is handled properly
    request.setServerPort(8888);
    portMapper.getTranslatedPortMappings().put(8888, 8443);
    response = new MockResponse();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("https://127.0.0.1:8443/bigWebApp/hello");
    portMapper = new PortMapperImpl();
    Map<String, String> map = new HashMap<>();
    map.put("8888", "9999");
    portMapper.setPortMappings(map);
    ep.setPortMapper(portMapper);
    response = new MockResponse();
    ep = new LoginUrlAuthenticationEntryPoint("/hello");
    ep.setPortMapper(new PortMapperImpl());
    ep.setForceHttps(true);
    ep.setPortMapper(portMapper);
    ep.afterPropertiesSet();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("https://127.0.0.1:9999/hello");
  }

  @Test
  public void testHttpsOperationFromOriginalHttpsUrl() throws Exception {
    MockRequest request = get("https://www.example.com:443").requestUri("/some_path")
            .build();
    MockResponse response = new MockResponse();
    LoginUrlAuthenticationEntryPoint ep = new LoginUrlAuthenticationEntryPoint("/hello");
    ep.setFavorRelativeUris(false);
    ep.setPortMapper(new PortMapperImpl());
    ep.setForceHttps(true);
    ep.setPortMapper(new PortMapperImpl());
    ep.afterPropertiesSet();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("https://www.example.com/hello");
    request.setServerPort(8443);
    response = new MockResponse();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("https://www.example.com:8443/hello");
    // access to https via http port
    request.setServerPort(8080);
    response = new MockResponse();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("https://www.example.com:8443/hello");
  }

  @Test
  public void testNormalOperation() throws Exception {
    LoginUrlAuthenticationEntryPoint ep = new LoginUrlAuthenticationEntryPoint("/bigWebApp/hello");
    ep.setPortMapper(new PortMapperImpl());
    ep.afterPropertiesSet();
    MockRequest request = get("/bigWebApp/some_path").build();
    MockResponse response = new MockResponse();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("/bigWebApp/hello");
  }

  @Test
  public void testOperationWhenHttpsRequestsButHttpsPortUnknown() throws Exception {
    LoginUrlAuthenticationEntryPoint ep = new LoginUrlAuthenticationEntryPoint("/bigWebApp/hello");
    ep.setFavorRelativeUris(false);
    ep.setForceHttps(true);
    ep.afterPropertiesSet();
    MockRequest request = get("http://localhost:8888").requestUri("/some_path")
            .build(); // NB: Port we can't resolve
    MockResponse response = new MockResponse();
    ep.commence(new MockServerHttpExchange(request, response), null);
    // Response doesn't switch to HTTPS, as we didn't know HTTP port 8888 to HTTP port
    // mapping
    assertThat(response.getRedirectedUrl()).isEqualTo("http://localhost:8888/bigWebApp/hello");
  }

  @Test
  public void testServerSideRedirectWithoutForceHttpsForwardsToLoginPage() throws Exception {
    LoginUrlAuthenticationEntryPoint ep = new LoginUrlAuthenticationEntryPoint("/hello");
    ep.setUseForward(true);
    ep.afterPropertiesSet();
    MockRequest request = get("/bigWebApp/some_path").build();
    MockResponse response = new MockResponse();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getForwardedUrl()).isEqualTo("/hello");
  }

  @Test
  public void testServerSideRedirectWithForceHttpsRedirectsCurrentRequest() throws Exception {
    LoginUrlAuthenticationEntryPoint ep = new LoginUrlAuthenticationEntryPoint("/hello");
    ep.setUseForward(true);
    ep.setForceHttps(true);
    ep.afterPropertiesSet();
    MockRequest request = get("http://127.0.0.1").requestUri("/bigWebApp/some_path").build();
    MockResponse response = new MockResponse();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("https://127.0.0.1/bigWebApp/some_path");
  }

  // SEC-1498
  @Test
  public void absoluteLoginFormUrlIsSupported() throws Exception {
    final String loginFormUrl = "https://somesite.com/login";
    LoginUrlAuthenticationEntryPoint ep = new LoginUrlAuthenticationEntryPoint(loginFormUrl);
    ep.afterPropertiesSet();
    MockResponse response = new MockResponse();
    ep.commence(new MockServerHttpExchange(new MockRequest("GET", "/someUrl"), response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo(loginFormUrl);
  }

  @Test
  public void absoluteLoginFormUrlCantBeUsedWithForwarding() throws Exception {
    final String loginFormUrl = "https://somesite.com/login";
    LoginUrlAuthenticationEntryPoint ep = new LoginUrlAuthenticationEntryPoint("https://somesite.com/login");
    ep.setUseForward(true);
    assertThatIllegalArgumentException().isThrownBy(ep::afterPropertiesSet);
  }

  @Test
  public void commenceWhenFavorRelativeUrisThenHttpsSchemeNotIncluded() throws Exception {
    MockRequest request = new MockRequest();
    request.setRequestURI("/some_path");
    request.setScheme("https");
    request.setServerName("www.example.com");
    request.setServerPort(443);
    MockResponse response = new MockResponse();
    LoginUrlAuthenticationEntryPoint ep = new LoginUrlAuthenticationEntryPoint("/hello");
    ep.setFavorRelativeUris(true);
    ep.setPortMapper(new PortMapperImpl());
    ep.setForceHttps(true);
    ep.setPortMapper(new PortMapperImpl());
    ep.afterPropertiesSet();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("/hello");
    request.setServerPort(8443);
    response = new MockResponse();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("/hello");
    // access to https via http port
    request.setServerPort(8080);
    response = new MockResponse();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("/hello");
  }

  @Test
  public void commenceWhenFavorRelativeUrisThenHttpSchemeNotIncluded() throws Exception {
    LoginUrlAuthenticationEntryPoint ep = new LoginUrlAuthenticationEntryPoint("/bigWebApp/hello");
    ep.setFavorRelativeUris(true);
    ep.setPortMapper(new PortMapperImpl());
    ep.afterPropertiesSet();
    MockRequest request = new MockRequest();
    request.setRequestURI("/some_path");
    request.setScheme("http");
    request.setServerName("localhost");
    request.setServerPort(80);
    MockResponse response = new MockResponse();
    ep.commence(new MockServerHttpExchange(request, response), null);
    assertThat(response.getRedirectedUrl()).isEqualTo("/bigWebApp/hello");
  }

}
