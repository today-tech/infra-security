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

package infra.security.web.csrf;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.web.csrf.CsrfTokenAssert.assertThatCsrfToken;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

/**
 * Tests for {@link CsrfTokenRequestAttributeHandler}.
 *
 * @author Steve Riesenberg
 */
public class CsrfTokenRequestAttributeHandlerTests {

  private MockRequest request;

  private MockResponse response;

  private CsrfToken token;

  private CsrfTokenRequestAttributeHandler handler;

  @BeforeEach
  public void setup() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.token = new DefaultCsrfToken("headerName", "paramName", "csrfTokenValue");
    this.handler = new CsrfTokenRequestAttributeHandler();
  }

  @Test
  public void handleWhenRequestIsNullThenThrowsIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.handler.handle(null, () -> this.token))
            .withMessage("request is required");
  }

  @Test
  public void handleWhenCsrfTokenSupplierIsNullThenThrowsIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.handler.handle(new MockServerHttpExchange(request, response), null))
            .withMessage("deferredCsrfToken is required");
  }

  @Test
  public void handleWhenCsrfTokenIsNullThenThrowsIllegalArgumentException() {
    // @formatter:off
		this.handler.setCsrfRequestAttributeName(null);
		assertThatIllegalStateException()
				.isThrownBy(() -> this.handler.handle(new MockServerHttpExchange(request, response), () -> null))
				.withMessage("csrfTokenSupplier returned null delegate");
		// @formatter:on
  }

  @Test
  public void handleWhenCsrfRequestAttributeSetThenUsed() {
    this.handler.setCsrfRequestAttributeName("_csrf");
    this.handler.handle(new MockServerHttpExchange(request, response), () -> this.token);
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isEqualTo(this.token);
    assertThatCsrfToken(this.request.getAttribute("_csrf")).isEqualTo(this.token);
  }

  @Test
  public void handleWhenValidParametersThenRequestAttributesSet() {
    this.handler.handle(new MockServerHttpExchange(request, response), () -> this.token);
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isEqualTo(this.token);
    assertThatCsrfToken(this.request.getAttribute("_csrf")).isEqualTo(this.token);
  }

  @Test
  public void resolveCsrfTokenValueWhenRequestIsNullThenThrowsIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.handler.resolveCsrfTokenValue(null, this.token))
            .withMessage("request is required");
  }

  @Test
  public void resolveCsrfTokenValueWhenCsrfTokenIsNullThenThrowsIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.handler.resolveCsrfTokenValue(new MockServerHttpExchange(request, response), null))
            .withMessage("csrfToken is required");
  }

  @Test
  public void resolveCsrfTokenValueWhenTokenNotSetThenReturnsNull() {
    String tokenValue = this.handler.resolveCsrfTokenValue(new MockServerHttpExchange(request, response), this.token);
    assertThat(tokenValue).isNull();
  }

  @Test
  public void resolveCsrfTokenValueWhenParameterSetThenReturnsTokenValue() {
    this.request.setParameter(this.token.getParameterName(), this.token.getToken());
    String tokenValue = this.handler.resolveCsrfTokenValue(new MockServerHttpExchange(request, response), this.token);
    assertThat(tokenValue).isEqualTo(this.token.getToken());
  }

  @Test
  public void resolveCsrfTokenValueWhenHeaderSetThenReturnsTokenValue() {
    this.request.addHeader(this.token.getHeaderName(), this.token.getToken());
    String tokenValue = this.handler.resolveCsrfTokenValue(new MockServerHttpExchange(request, response), this.token);
    assertThat(tokenValue).isEqualTo(this.token.getToken());
  }

  @Test
  public void resolveCsrfTokenValueWhenHeaderAndParameterSetThenHeaderIsPreferred() {
    this.request.addHeader(this.token.getHeaderName(), "header");
    this.request.setParameter(this.token.getParameterName(), "parameter");
    String tokenValue = this.handler.resolveCsrfTokenValue(new MockServerHttpExchange(request, response), this.token);
    assertThat(tokenValue).isEqualTo("header");
  }

}
