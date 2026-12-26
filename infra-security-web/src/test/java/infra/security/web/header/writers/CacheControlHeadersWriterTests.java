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

import infra.http.HttpStatus;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 *
 */
public class CacheControlHeadersWriterTests {

  private MockRequest request;

  private MockResponse response;

  private CacheControlHeadersWriter writer;

  @BeforeEach
  public void setup() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.writer = new CacheControlHeadersWriter();
  }

  @Test
  public void writeHeaders() {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.writer.writeHeaders(context);
    context.flush();
    assertThat(this.response.getHeaderNames()).hasSize(3);
    assertThat(this.response.getHeaderValues("Cache-Control"))
            .containsOnly("no-cache, no-store, max-age=0, must-revalidate");
    assertThat(this.response.getHeaderValues("Pragma")).containsOnly("no-cache");
    assertThat(this.response.getHeaderValues("Expires")).containsOnly("0");
  }

  // gh-2953
  @Test
  public void writeHeadersDisabledIfCacheControl() {
    this.response.setHeader("Cache-Control", "max-age: 123");
    this.writer.writeHeaders(new MockServerHttpExchange(request, response));
    assertThat(this.response.getHeaderNames()).hasSize(1);
    assertThat(this.response.getHeaderValues("Cache-Control")).containsOnly("max-age: 123");
    assertThat(this.response.getHeaderValue("Pragma")).isNull();
    assertThat(this.response.getHeaderValue("Expires")).isNull();
  }

  @Test
  public void writeHeadersDisabledIfPragma() {
    this.response.setHeader("Pragma", "mock");
    this.writer.writeHeaders(new MockServerHttpExchange(request, response));
    assertThat(this.response.getHeaderNames()).hasSize(1);
    assertThat(this.response.getHeaderValues("Pragma")).containsOnly("mock");
    assertThat(this.response.getHeaderValue("Expires")).isNull();
    assertThat(this.response.getHeaderValue("Cache-Control")).isNull();
  }

  @Test
  public void writeHeadersDisabledIfExpires() {
    this.response.setHeader("Expires", "mock");
    this.writer.writeHeaders(new MockServerHttpExchange(request, response));
    assertThat(this.response.getHeaderNames()).hasSize(1);
    assertThat(this.response.getHeaderValues("Expires")).containsOnly("mock");
    assertThat(this.response.getHeaderValue("Cache-Control")).isNull();
    assertThat(this.response.getHeaderValue("Pragma")).isNull();
  }

  @Test
  // gh-5534
  public void writeHeadersDisabledIfNotModified() {
    this.response.setStatus(HttpStatus.NOT_MODIFIED.value());
    this.writer.writeHeaders(new MockServerHttpExchange(request, response));
    assertThat(this.response.getHeaderNames()).isEmpty();
  }

}
