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

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 * @author Ankur Pathak
 */
public class XFrameOptionsHeaderWriterTests {

  private MockRequest request = new MockRequest();

  private MockResponse response = new MockResponse();

  private static final String XFRAME_OPTIONS_HEADER = "X-Frame-Options";

  @Test
  public void writeHeadersWhenWhiteList() {
    WhiteListedAllowFromStrategy whitelist = new WhiteListedAllowFromStrategy(Arrays.asList("example.com"));
    XFrameOptionsHeaderWriter writer = new XFrameOptionsHeaderWriter(whitelist);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    writer.writeHeaders(context);
    context.flush();
    assertThat(this.response.getHeaderValue(XFrameOptionsHeaderWriter.XFRAME_OPTIONS_HEADER)).isEqualTo("DENY");
  }

  @Test
  public void writeHeaderWhenNotPresent() {
    WhiteListedAllowFromStrategy whitelist = new WhiteListedAllowFromStrategy(
            Collections.singletonList("example.com"));
    XFrameOptionsHeaderWriter writer = new XFrameOptionsHeaderWriter(whitelist);
    String value = new String("value");
    this.response.setHeader(XFRAME_OPTIONS_HEADER, value);
    writer.writeHeaders(new MockServerHttpExchange(request, response));
    assertThat(this.response.getHeader(XFRAME_OPTIONS_HEADER)).isSameAs(value);
  }

}
