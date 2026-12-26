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

import org.junit.jupiter.api.Test;

import java.util.NoSuchElementException;

import infra.security.web.FilterInvocation.DummyRequest;
import infra.security.web.util.UrlUtils;
import infra.web.FilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static infra.security.web.servlet.TestMockHttpServletRequests.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;

/**
 * Tests {@link FilterInvocation}.
 *
 * @author Ben Alex
 * @author colin sampaleanu
 */
public class FilterInvocationTests {

  @Test
  public void testGettersAndStringMethods() {
    MockRequest request = get().requestUri("/mycontext", "/HelloWorld", "/some/more/segments.html")
            .build();
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    FilterInvocation fi = new FilterInvocation(context, chain);
    assertThat(fi.context()).isEqualTo(context);
    assertThat(fi.getChain()).isEqualTo(chain);
    assertThat(fi.getRequestUrl()).isEqualTo("/mycontext/HelloWorld/some/more/segments.html");
    assertThat(fi.toString()).isEqualTo("filter invocation [GET /mycontext/HelloWorld/some/more/segments.html]");
    assertThat(fi.getFullRequestUrl()).isEqualTo("http://localhost/mycontext/HelloWorld/some/more/segments.html");
  }

  @Test
  public void testRejectsNullFilterChain() {
    MockRequest request = new MockRequest(null, null);
    MockResponse response = new MockResponse();
    assertThatIllegalArgumentException().isThrownBy(() -> new FilterInvocation(new MockServerHttpExchange(request, response), null));
  }

  @Test
  public void testStringMethodsWithAQueryString() {
    MockRequest request = get().requestUri("/mycontext", "/HelloWorld", null)
            .queryString("foo=bar")
            .build();
    MockResponse response = new MockResponse();
    FilterInvocation fi = new FilterInvocation(new MockServerHttpExchange(request, response), mock(FilterChain.class));
    assertThat(fi.getRequestUrl()).isEqualTo("/mycontext/HelloWorld?foo=bar");
    assertThat(fi.toString()).isEqualTo("filter invocation [GET /mycontext/HelloWorld?foo=bar]");
    assertThat(fi.getFullRequestUrl()).isEqualTo("http://localhost/mycontext/HelloWorld?foo=bar");
  }

  @Test
  public void testStringMethodsWithoutAnyQueryString() {
    MockRequest request = get().requestUri("/mycontext", "/HelloWorld", null).build();
    MockResponse response = new MockResponse();
    FilterInvocation fi = new FilterInvocation(new MockServerHttpExchange(request, response), mock(FilterChain.class));
    assertThat(fi.getRequestUrl()).isEqualTo("/mycontext/HelloWorld");
    assertThat(fi.toString()).isEqualTo("filter invocation [GET /mycontext/HelloWorld]");
    assertThat(fi.getFullRequestUrl()).isEqualTo("http://localhost/mycontext/HelloWorld");
  }

  @Test
  public void dummyRequestIsSupportedByUrlUtils() {
    DummyRequest request = new DummyRequest();
    request.setRequestURI("/something");
    UrlUtils.buildRequestUrl(request);
  }

  @Test
  public void testDummyRequestGetHeaders() {
    DummyRequest request = new DummyRequest();
    request.addHeader_("known", "val");
    var headers = request.getHeaders("known").iterator();
    assertThat(headers.hasNext()).isTrue();
    assertThat(headers.next()).isEqualTo("val");
    assertThat(headers.hasNext()).isFalse();
    assertThatExceptionOfType(NoSuchElementException.class).isThrownBy(headers::next);
  }

  @Test
  public void testDummyRequestGetHeadersNull() {
    DummyRequest request = new DummyRequest();
    var headers = request.getHeaders("unknown").iterator();
    assertThat(headers.hasNext()).isFalse();
    assertThatExceptionOfType(NoSuchElementException.class).isThrownBy(headers::next);
  }

}
