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

package infra.security.web.savedrequest;

import org.junit.jupiter.api.Test;

import infra.http.MediaType;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.api.Cookie;

import static infra.http.HttpMethod.PUT;
import static org.assertj.core.api.Assertions.assertThat;

class SavedRequestAwareWrapperTests {

  private SavedRequestAwareWrapper createWrapper(MockRequest requestToSave, MockRequest requestToWrap) {
    DefaultSavedRequest saved = new DefaultSavedRequest(new MockServerHttpExchange(requestToSave));
    return new SavedRequestAwareWrapper(saved, new MockServerHttpExchange(requestToWrap));
  }

  @Test
  public void savedRequestCookiesAreIgnored() {
    MockRequest newRequest = new MockRequest();
    newRequest.setCookies(new Cookie("cookie", "fromnew"));
    MockRequest savedRequest = new MockRequest();
    savedRequest.setCookies(new Cookie("cookie", "fromsaved"));
    SavedRequestAwareWrapper wrapper = createWrapper(savedRequest, newRequest);
    assertThat(wrapper.getCookies()).hasSize(1);
    assertThat(wrapper.getCookies()[0].getValue()).isEqualTo("fromnew");
  }

  @Test
  /*
   * SEC-830. Assume we have a request to /someUrl?action=foo (the saved request) and
   * then RequestDispatcher.forward() it to /someUrl?action=bar. What should action
   * parameter be before and during the forward?
   */
  public void wrappedRequestParameterTakesPrecedenceOverSavedRequest() {
    MockRequest savedRequest = new MockRequest();
    savedRequest.setParameter("action", "foo");
    MockRequest wrappedRequest = new MockRequest();
    SavedRequestAwareWrapper wrapper = createWrapper(savedRequest, wrappedRequest);
    assertThat(wrapper.getParameter("action")).isEqualTo("foo");
    // The request after forward
    wrappedRequest.setParameter("action", "bar");
    wrapper = createWrapper(savedRequest, wrappedRequest);
    assertThat(wrapper.getParameter("action")).isEqualTo("bar");
    // Both values should be set, but "bar" should be first
    assertThat(wrapper.getParameterValues("action")).hasSize(2);
    assertThat(wrapper.getParameterValues("action")[0]).isEqualTo("bar");
  }

  @Test
  public void savedRequestDoesntCreateDuplicateParams() {
    MockRequest savedRequest = new MockRequest();
    savedRequest.setParameter("action", "foo");
    MockRequest wrappedRequest = new MockRequest();
    wrappedRequest.setParameter("action", "foo");
    SavedRequestAwareWrapper wrapper = createWrapper(savedRequest, wrappedRequest);
    assertThat(wrapper.getParameterValues("action")).hasSize(1);
    assertThat(wrapper.getParameters()).hasSize(1);
    assertThat(wrapper.getParameters().get("action")).hasSize(1);
  }

  @Test
  public void savedRequestHeadersTakePrecedence() {
    MockRequest savedRequest = new MockRequest();
    savedRequest.addHeader("Authorization", "foo");
    MockRequest wrappedRequest = new MockRequest();
    wrappedRequest.addHeader("Authorization", "bar");
    SavedRequestAwareWrapper wrapper = createWrapper(savedRequest, wrappedRequest);
    assertThat(wrapper.getHeader("Authorization")).isEqualTo("foo");
  }

  @Test
  public void getParametersReturnsNullIfParameterIsntSet() {
    SavedRequestAwareWrapper wrapper = createWrapper(new MockRequest(), new MockRequest());
    assertThat(wrapper.getParameterValues("action")).isNull();
    assertThat(wrapper.getParameters().get("action")).isNull();
  }

  @Test
  public void getParametersReturnsCombinedSavedAndWrappedRequestValues() {
    MockRequest savedRequest = new MockRequest();
    savedRequest.setParameter("action", "foo");
    MockRequest wrappedRequest = new MockRequest();
    SavedRequestAwareWrapper wrapper = createWrapper(savedRequest, wrappedRequest);
    assertThat(wrapper.getParameterValues("action")).isEqualTo(new Object[] { "foo" });
    wrappedRequest.setParameter("action", "bar");
    wrapper = createWrapper(savedRequest, wrappedRequest);
    assertThat(wrapper.getParameterValues("action")).isEqualTo(new Object[] { "bar", "foo" });
    // Check map is consistent
    var valuesFromMap = wrapper.getParameters().get("action");
    assertThat(valuesFromMap).hasSize(2);
    assertThat(valuesFromMap.get(0)).isEqualTo("bar");
  }

  @Test
  public void correctHttpMethodIsReturned() {
    MockRequest request = new MockRequest("PUT", "/notused");
    SavedRequestAwareWrapper wrapper = createWrapper(request, new MockRequest("GET", "/notused"));
    assertThat(wrapper.getMethod()).isEqualTo(PUT);
  }

  @Test
  public void correctContentTypeIsReturned() {
    MockRequest request = new MockRequest("PUT", "/notused");
    request.setContentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE);

    SavedRequestAwareWrapper wrapper = createWrapper(request, new MockRequest("GET", "/notused"));
    assertThat(wrapper.getContentType()).isEqualTo(MediaType.APPLICATION_FORM_URLENCODED);
  }

}
