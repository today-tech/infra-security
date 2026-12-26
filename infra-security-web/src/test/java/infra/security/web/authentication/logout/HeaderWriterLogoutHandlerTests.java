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

package infra.security.web.authentication.logout;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.security.core.Authentication;
import infra.security.web.header.HeaderWriter;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * @author Rafiullah Hamedy
 * @author Josh Cummings
 * @see HeaderWriterLogoutHandler
 */
public class HeaderWriterLogoutHandlerTests {

  private MockResponse response;

  private MockRequest request;

  @BeforeEach
  public void setup() {
    this.response = new MockResponse();
    this.request = new MockRequest();
  }

  @Test
  public void constructorWhenHeaderWriterIsNullThenThrowsException() {
    assertThatIllegalArgumentException().isThrownBy(() -> new HeaderWriterLogoutHandler(null))
            .withMessage("headerWriter is required");
  }

  @Test
  public void logoutWhenHasHeaderWriterThenInvoked() {
    HeaderWriter headerWriter = mock(HeaderWriter.class);
    HeaderWriterLogoutHandler handler = new HeaderWriterLogoutHandler(headerWriter);
    handler.logout(new MockServerHttpExchange(request, response), mock(Authentication.class));
    verify(headerWriter).writeHeaders(new MockServerHttpExchange(request, response));
  }

}
