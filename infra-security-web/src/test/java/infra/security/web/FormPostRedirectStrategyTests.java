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

package infra.security.web;

import org.assertj.core.api.ThrowingConsumer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import infra.http.HttpStatus;
import infra.http.MediaType;
import infra.test.web.mock.request.MockMvcRequestBuilders;
import infra.web.mock.DefaultMockContext;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;

public class FormPostRedirectStrategyTests {

  private static final String POLICY_DIRECTIVE_PATTERN = "script-src 'nonce-(.+)'";

  private FormPostRedirectStrategy redirectStrategy;

  private MockRequest request;

  private MockResponse response;

  @BeforeEach
  public void beforeEach() {
    this.redirectStrategy = new FormPostRedirectStrategy();
    // the request URL doesn't matter
    this.request = MockMvcRequestBuilders.get("https://localhost").buildRequest(new DefaultMockContext());
    this.response = new MockResponse();
  }

  @Test
  public void absoluteUrlNoParametersRedirect() throws IOException {
    this.redirectStrategy.sendRedirect(new MockServerHttpExchange(this.request, this.response), "https://example.com");
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.OK.value());
    assertThat(this.response.getContentType()).isEqualTo(MediaType.TEXT_HTML_VALUE);
    assertThat(this.response.getContentAsString()).contains("action=\"https://example.com\"");
    assertThat(this.response).satisfies(hasScriptSrcNonce());
  }

  @Test
  public void rootRelativeUrlNoParametersRedirect() throws IOException {
    this.redirectStrategy.sendRedirect(new MockServerHttpExchange(request, response), "/test");
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.OK.value());
    assertThat(this.response.getContentType()).isEqualTo(MediaType.TEXT_HTML_VALUE);
    assertThat(this.response.getContentAsString()).contains("action=\"/test\"");
    assertThat(this.response).satisfies(hasScriptSrcNonce());
  }

  @Test
  public void relativeUrlNoParametersRedirect() throws IOException {
    this.redirectStrategy.sendRedirect(new MockServerHttpExchange(request, response), "test");
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.OK.value());
    assertThat(this.response.getContentType()).isEqualTo(MediaType.TEXT_HTML_VALUE);
    assertThat(this.response.getContentAsString()).contains("action=\"test\"");
    assertThat(this.response).satisfies(hasScriptSrcNonce());
  }

  @Test
  public void absoluteUrlWithFragmentRedirect() throws IOException {
    this.redirectStrategy.sendRedirect(new MockServerHttpExchange(request, response), "https://example.com/path#fragment");
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.OK.value());
    assertThat(this.response.getContentType()).isEqualTo(MediaType.TEXT_HTML_VALUE);
    assertThat(this.response.getContentAsString()).contains("action=\"https://example.com/path#fragment\"");
    assertThat(this.response).satisfies(hasScriptSrcNonce());
  }

  @Test
  public void absoluteUrlWithQueryParamsRedirect() throws IOException {
    this.redirectStrategy.sendRedirect(new MockServerHttpExchange(request, response),
            "https://example.com/path?param1=one&param2=two#fragment");
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.OK.value());
    assertThat(this.response.getContentType()).isEqualTo(MediaType.TEXT_HTML_VALUE);
    assertThat(this.response.getContentAsString()).contains("action=\"https://example.com/path#fragment\"");
    assertThat(this.response.getContentAsString())
            .contains("<input name=\"param1\" type=\"hidden\" value=\"one\" />");
    assertThat(this.response.getContentAsString())
            .contains("<input name=\"param2\" type=\"hidden\" value=\"two\" />");
    assertThat(this.response).satisfies(hasScriptSrcNonce());
  }

  // gh-19136

  @Test
  public void absoluteUrlWithPercentEncodedQueryParamsRedirect() throws IOException {
    this.redirectStrategy.sendRedirect(new MockServerHttpExchange(request, response), "https://example.com/cb?payload=a%2Bb%2Fc%3D");
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.OK.value());
    assertThat(this.response.getContentType()).isEqualTo(MediaType.TEXT_HTML_VALUE);
    assertThat(this.response.getContentAsString()).contains("action=\"https://example.com/cb\"");
    assertThat(this.response.getContentAsString())
            .contains("<input name=\"payload\" type=\"hidden\" value=\"a+b/c=\" />");
    assertThat(this.response).satisfies(hasScriptSrcNonce());
  }

  private ThrowingConsumer<MockResponse> hasScriptSrcNonce() {
    return (response) -> {
      final String policyDirective = response.getHeader("Content-Security-Policy");
      assertThat(policyDirective).isNotEmpty();
      assertThat(policyDirective).matches(POLICY_DIRECTIVE_PATTERN);

      final String nonce = policyDirective.replaceFirst(POLICY_DIRECTIVE_PATTERN, "$1");
      assertThat(response.getContentAsString()).contains("<script nonce=\"%s\">".formatted(nonce));
    };
  }

}
