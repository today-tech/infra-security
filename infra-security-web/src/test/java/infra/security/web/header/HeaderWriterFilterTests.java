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

package infra.security.web.header;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests for the {@code HeadersFilter}
 *
 * @author Marten Deinum
 * @author Rob Winch
 */
@ExtendWith(MockitoExtension.class)
public class HeaderWriterFilterTests {

  @Mock
  private HeaderWriter writer1;

  @Mock
  private HeaderWriter writer2;

  @Test
  public void noHeadersConfigured() {
    assertThatIllegalArgumentException().isThrownBy(() -> new HeaderWriterFilter(new ArrayList<>()));
  }

  @Test
  public void constructorNullWriters() {
    assertThatIllegalArgumentException().isThrownBy(() -> new HeaderWriterFilter(null));
  }

  @Test
  public void additionalHeadersShouldBeAddedToTheResponse() throws Exception {
    List<HeaderWriter> headerWriters = new ArrayList<>();
    headerWriters.add(this.writer1);
    headerWriters.add(this.writer2);
    HeaderWriterFilter filter = new HeaderWriterFilter(headerWriters);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockFilterChain filterChain = new MockFilterChain();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, filterChain);
    verify(this.writer1).writeHeaders(context);
    verify(this.writer2).writeHeaders(context);
  }

  @Test
  public void headersDelayed() throws Exception {
    HeaderWriterFilter filter = new HeaderWriterFilter(List.of(this.writer1));
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    filter.doFilter(new MockServerHttpExchange(request, response), (request1) -> {
      verifyNoMoreInteractions(HeaderWriterFilterTests.this.writer1);
      request1.flush();
      verify(HeaderWriterFilterTests.this.writer1).writeHeaders(any(ServerHttpExchange.class));
    });
  }

  @Test
  public void headersWrittenAtBeginningOfRequest() throws Exception {
    HeaderWriterFilter filter = new HeaderWriterFilter(Collections.singletonList(this.writer1));
    filter.setShouldWriteHeadersEagerly(true);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    filter.doFilter(new MockServerHttpExchange(request, response), (request1) -> verify(HeaderWriterFilterTests.this.writer1)
            .writeHeaders(any(ServerHttpExchange.class)));
    verifyNoMoreInteractions(this.writer1);
  }

}
