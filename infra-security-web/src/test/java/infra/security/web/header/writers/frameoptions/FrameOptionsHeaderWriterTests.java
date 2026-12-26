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

package infra.security.web.header.writers.frameoptions;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.security.web.header.writers.frameoptions.XFrameOptionsHeaderWriter.XFrameOptionsMode;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.BDDMockito.given;

/**
 * @author Rob Winch
 *
 */
@ExtendWith(MockitoExtension.class)
public class FrameOptionsHeaderWriterTests {

  @Mock
  private AllowFromStrategy strategy;

  private MockResponse response;

  private MockRequest request;

  private XFrameOptionsHeaderWriter writer;

  @BeforeEach
  public void setup() {
    this.request = new MockRequest();
    this.response = new MockResponse();
  }

  @Test
  public void constructorNullMode() {
    assertThatIllegalArgumentException().isThrownBy(() -> new XFrameOptionsHeaderWriter((XFrameOptionsMode) null));
  }

  @Test
  public void constructorAllowFromNoAllowFromStrategy() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new XFrameOptionsHeaderWriter(XFrameOptionsMode.ALLOW_FROM));
  }

  @Test
  public void constructorNullAllowFromStrategy() {
    assertThatIllegalArgumentException().isThrownBy(() -> new XFrameOptionsHeaderWriter((AllowFromStrategy) null));
  }

  @Test
  public void writeHeadersAllowFromReturnsNull() {
    this.writer = new XFrameOptionsHeaderWriter(this.strategy);
    this.writer.writeHeaders(new MockServerHttpExchange(request, response));
    assertThat(this.response.getHeaderNames()).isEmpty();
  }

  @Test
  public void writeHeadersAllowFrom() {
    String allowFromValue = "https://example.com/";
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.strategy.getAllowFromValue(context)).willReturn(allowFromValue);
    this.writer = new XFrameOptionsHeaderWriter(this.strategy);
    this.writer.writeHeaders(context);
    context.flush();
    assertThat(this.response.getHeaderNames()).hasSize(1);
    assertThat(this.response.getHeader(XFrameOptionsHeaderWriter.XFRAME_OPTIONS_HEADER))
            .isEqualTo("ALLOW-FROM " + allowFromValue);
  }

  @Test
  public void writeHeadersDeny() {
    this.writer = new XFrameOptionsHeaderWriter(XFrameOptionsMode.DENY);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.writer.writeHeaders(context);
    context.flush();
    assertThat(this.response.getHeaderNames()).hasSize(1);
    assertThat(this.response.getHeader(XFrameOptionsHeaderWriter.XFRAME_OPTIONS_HEADER)).isEqualTo("DENY");
  }

  @Test
  public void writeHeadersSameOrigin() {
    this.writer = new XFrameOptionsHeaderWriter(XFrameOptionsMode.SAMEORIGIN);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.writer.writeHeaders(context);
    context.flush();
    assertThat(this.response.getHeaderNames()).hasSize(1);
    assertThat(this.response.getHeader(XFrameOptionsHeaderWriter.XFRAME_OPTIONS_HEADER)).isEqualTo("SAMEORIGIN");
  }

  @Test
  public void writeHeadersTwiceLastWins() {
    this.writer = new XFrameOptionsHeaderWriter(XFrameOptionsMode.SAMEORIGIN);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.writer.writeHeaders(context);
    this.writer = new XFrameOptionsHeaderWriter(XFrameOptionsMode.DENY);
    this.writer.writeHeaders(context);
    context.flush();
    assertThat(this.response.getHeaderNames()).hasSize(1);
    assertThat(this.response.getHeader(XFrameOptionsHeaderWriter.XFRAME_OPTIONS_HEADER)).isEqualTo("DENY");
  }

}
