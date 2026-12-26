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

package infra.security.web.header.writers;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Rob Winch
 * @author Ankur Pathak
 * @author Daniel Garnier-Moiroux
 *
 */
public class XXssProtectionHeaderWriterTests {

  private MockRequest request;

  private MockResponse response;

  private XXssProtectionHeaderWriter writer;

  private static final String XSS_PROTECTION_HEADER = "X-XSS-Protection";

  @BeforeEach
  public void setup() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.writer = new XXssProtectionHeaderWriter();
  }

  @Test
  public void writeHeaders() {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.writer.writeHeaders(context);
    context.flush();
    assertThat(this.response.getHeaderNames()).hasSize(1);
    assertThat(this.response.getHeaderValues("X-XSS-Protection")).containsOnly("0");
  }

  @Test
  public void writeHeaderWhenNotPresent() {
    String value = new String("value");
    this.response.setHeader(XSS_PROTECTION_HEADER, value);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.writer.writeHeaders(context);
    context.flush();
    assertThat(this.response.getHeader(XSS_PROTECTION_HEADER)).isSameAs(value);
  }

  @Test
  void writeHeaderWhenDisabled() {
    this.writer.setHeaderValue(XXssProtectionHeaderWriter.HeaderValue.DISABLED);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.writer.writeHeaders(context);
    context.flush();
    assertThat(this.response.getHeaderNames()).hasSize(1);
    assertThat(this.response.getHeaderValues("X-XSS-Protection")).containsOnly("0");
  }

  @Test
  void writeHeaderWhenEnabled() {
    this.writer.setHeaderValue(XXssProtectionHeaderWriter.HeaderValue.ENABLED);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.writer.writeHeaders(context);
    context.flush();
    assertThat(this.response.getHeaderNames()).hasSize(1);
    assertThat(this.response.getHeaderValues("X-XSS-Protection")).containsOnly("1");
  }

  @Test
  void writeHeaderWhenEnabledModeBlock() {
    this.writer.setHeaderValue(XXssProtectionHeaderWriter.HeaderValue.ENABLED_MODE_BLOCK);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.writer.writeHeaders(context);
    context.flush();
    assertThat(this.response.getHeaderNames()).hasSize(1);
    assertThat(this.response.getHeaderValues("X-XSS-Protection")).containsOnly("1; mode=block");
  }

  @Test
  public void setHeaderValueNullThenThrowsIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.writer.setHeaderValue(null))
            .withMessage("headerValue is required");
  }

}
