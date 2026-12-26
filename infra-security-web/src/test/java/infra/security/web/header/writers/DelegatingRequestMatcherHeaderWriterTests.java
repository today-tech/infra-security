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
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.security.web.header.HeaderWriter;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 *
 */
@ExtendWith(MockitoExtension.class)
public class DelegatingRequestMatcherHeaderWriterTests {

  @Mock
  private RequestMatcher matcher;

  @Mock
  private HeaderWriter delegate;

  private MockRequest request;

  private MockResponse response;

  private DelegatingRequestMatcherHeaderWriter headerWriter;

  @BeforeEach
  public void setup() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.headerWriter = new DelegatingRequestMatcherHeaderWriter(this.matcher, this.delegate);
  }

  @Test
  public void constructorNullRequestMatcher() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new DelegatingRequestMatcherHeaderWriter(null, this.delegate));
  }

  @Test
  public void constructorNullDelegate() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new DelegatingRequestMatcherHeaderWriter(this.matcher, null));
  }

  @Test
  public void writeHeadersOnMatch() {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.matcher.matches(context)).willReturn(true);
    this.headerWriter.writeHeaders(context);
    context.flush();
    verify(this.delegate).writeHeaders(context);
  }

  @Test
  public void writeHeadersOnNoMatch() {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.matcher.matches(context)).willReturn(false);
    this.headerWriter.writeHeaders(context);
    context.flush();
    verify(this.delegate, times(0)).writeHeaders(context);
  }

}
