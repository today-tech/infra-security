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

package infra.security.web.authentication;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Dayan Kodippily
 */
public class AbstractAuthenticationTargetUrlRequestHandlerTests {

  public static final String REQUEST_URI = "https://example.org";

  public static final String DEFAULT_TARGET_URL = "/defaultTarget";

  public static final String REFERER_URL = "https://www.springsource.com/";

  public static final String TARGET_URL = "https://example.org/target";

  private MockRequest request;

  private MockResponse response;

  private AbstractAuthenticationTargetUrlRequestHandler handler;

  @BeforeEach
  void setUp() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.handler = new AbstractAuthenticationTargetUrlRequestHandler() {
      @Override
      protected String determineTargetUrl(ServerHttpExchange request) {
        return super.determineTargetUrl(request);
      }
    };
    this.handler.setDefaultTargetUrl(DEFAULT_TARGET_URL);
    this.request.setRequestURI(REQUEST_URI);
  }

  @Test
  void returnDefaultTargetUrlIfUseDefaultTargetUrlTrue() {
    this.handler.setAlwaysUseDefaultTargetUrl(true);
    assertThat(this.handler.determineTargetUrl(new MockServerHttpExchange(request, response))).isEqualTo(DEFAULT_TARGET_URL);
  }

  @Test
  void returnTargetUrlParamValueIfParamHasValue() {
    this.handler.setTargetUrlParameter("param");
    this.request.setParameter("param", TARGET_URL);
    assertThat(this.handler.determineTargetUrl(new MockServerHttpExchange(request, response))).isEqualTo(TARGET_URL);
  }

  @Test
  void targetUrlParamValueTakePrecedenceOverRefererIfParamHasValue() {
    this.handler.setUseReferer(true);
    this.handler.setTargetUrlParameter("param");
    this.request.setParameter("param", TARGET_URL);
    assertThat(this.handler.determineTargetUrl(new MockServerHttpExchange(request, response))).isEqualTo(TARGET_URL);
  }

  @Test
  void returnDefaultTargetUrlIfTargetUrlParamHasNoValue() {
    this.handler.setTargetUrlParameter("param");
    this.request.setParameter("param", "");
    assertThat(this.handler.determineTargetUrl(new MockServerHttpExchange(request, response))).isEqualTo(DEFAULT_TARGET_URL);
  }

  @Test
  void returnDefaultTargetUrlIfTargetUrlParamHasNoValueContainsOnlyWhiteSpaces() {
    this.handler.setTargetUrlParameter("param");
    this.request.setParameter("param", "   ");
    assertThat(this.handler.determineTargetUrl(new MockServerHttpExchange(request, response))).isEqualTo(DEFAULT_TARGET_URL);
  }

  @Test
  void returnRefererUrlIfUseRefererIsTrue() {
    this.handler.setUseReferer(true);
    this.request.addHeader("Referer", REFERER_URL);
    assertThat(this.handler.determineTargetUrl(new MockServerHttpExchange(request, response))).isEqualTo(REFERER_URL);
  }

  @Test
  void returnDefaultTargetUrlIfUseRefererIsFalse() {
    this.handler.setUseReferer(false);
    this.request.addHeader("Referer", REFERER_URL);
    assertThat(this.handler.determineTargetUrl(new MockServerHttpExchange(request, response))).isEqualTo(DEFAULT_TARGET_URL);
  }

  @Test
  void setRedirectStrategyWhenGivenNullThenThrowsException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.handler.setRedirectStrategy(null));
  }

  // gh-18805
  @Test
  void returnDefaultUrlIfUseRefererIsTrueAndRefererHeaderIsEmpty() {
    this.handler.setUseReferer(true);
    this.request.addHeader("Referer", "");
    assertThat(this.handler.determineTargetUrl(new MockServerHttpExchange(request, response))).isEqualTo(DEFAULT_TARGET_URL);
  }

}
