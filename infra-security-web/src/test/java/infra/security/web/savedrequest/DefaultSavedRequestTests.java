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

import java.net.URL;

import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;

public class DefaultSavedRequestTests {

  // SEC-308, SEC-315
  @Test
  public void headersAreCaseInsensitive() {
    MockRequest request = new MockRequest();
    request.addHeader("USER-aGenT", "Mozilla");
    DefaultSavedRequest saved = new DefaultSavedRequest(new MockServerHttpExchange(request));
    assertThat(saved.getHeaderValues("user-agent").get(0)).isEqualTo("Mozilla");
  }

  // SEC-1412
  @Test
  public void discardsIfNoneMatchHeader() {
    MockRequest request = new MockRequest();
    request.addHeader("If-None-Match", "somehashvalue");
    DefaultSavedRequest saved = new DefaultSavedRequest(new MockServerHttpExchange(request));
    assertThat(saved.getHeaderValues("if-none-match")).isEmpty();
  }

  // SEC-3082
  @Test
  public void parametersAreCaseSensitive() {
    MockRequest request = new MockRequest();
    request.addParameter("AnotHerTest", "Hi dad");
    request.addParameter("thisisatest", "Hi mom");
    DefaultSavedRequest saved = new DefaultSavedRequest(new MockServerHttpExchange(request));
    assertThat(saved.getParameterValues("thisisatest").get(0)).isEqualTo("Hi mom");
    assertThat(saved.getParameterValues("anothertest")).isNull();
  }

  @Test
  public void getRedirectUrlWhenNoQueryAndDefaultMatchingRequestParameterNameThenNoQuery() throws Exception {
    DefaultSavedRequest savedRequest = new DefaultSavedRequest(new MockServerHttpExchange());
    assertThat(savedRequest.getParameterMap()).doesNotContainKey("success");
    assertThat(new URL(savedRequest.getRedirectUrl())).hasNoQuery();
  }

  @Test
  public void getRedirectUrlWhenQueryAndDefaultMatchingRequestParameterNameNullThenNoQuery() throws Exception {
    MockRequest request = new MockRequest();
    request.setQueryString("foo=bar");
    DefaultSavedRequest savedRequest = new DefaultSavedRequest(new MockServerHttpExchange(request));
    assertThat(savedRequest.getParameterMap()).doesNotContainKey("success");
    assertThat(new URL(savedRequest.getRedirectUrl())).hasQuery("foo=bar");
  }

  @Test
  public void getRedirectUrlWhenNoQueryAndNullMatchingRequestParameterNameThenNoQuery() throws Exception {
    DefaultSavedRequest savedRequest = new DefaultSavedRequest(new MockServerHttpExchange());
    assertThat(savedRequest.getParameterMap()).doesNotContainKey("success");
    assertThat(new URL(savedRequest.getRedirectUrl())).hasNoQuery();
  }

  @Test
  public void getRedirectUrlWhenNoQueryAndMatchingRequestParameterNameThenQuery() throws Exception {
    DefaultSavedRequest savedRequest = new DefaultSavedRequest(new MockServerHttpExchange(), "success");
    assertThat(savedRequest.getParameterMap()).doesNotContainKey("success");
    assertThat(new URL(savedRequest.getRedirectUrl())).hasQuery("success");
  }

  @Test
  public void getRedirectUrlWhenQueryEmptyAndMatchingRequestParameterNameThenQuery() throws Exception {
    MockRequest request = new MockRequest();
    request.setQueryString("");
    DefaultSavedRequest savedRequest = new DefaultSavedRequest(new MockServerHttpExchange(request), "success");
    assertThat(savedRequest.getParameterMap()).doesNotContainKey("success");
    assertThat(new URL(savedRequest.getRedirectUrl())).hasQuery("success");
  }

  @Test
  public void getRedirectUrlWhenQueryEndsAmpersandAndMatchingRequestParameterNameThenQuery() throws Exception {
    MockRequest request = new MockRequest();
    request.setQueryString("foo=bar&");
    DefaultSavedRequest savedRequest = new DefaultSavedRequest(new MockServerHttpExchange(request), "success");
    assertThat(savedRequest.getParameterMap()).doesNotContainKey("success");
    assertThat(new URL(savedRequest.getRedirectUrl())).hasQuery("foo=bar&success");
  }

  @Test
  public void getRedirectUrlWhenQueryDoesNotEndAmpersandAndMatchingRequestParameterNameThenQuery() throws Exception {
    MockRequest request = new MockRequest();
    request.setQueryString("foo=bar");
    DefaultSavedRequest savedRequest = new DefaultSavedRequest(new MockServerHttpExchange(request), "success");
    assertThat(savedRequest.getParameterMap()).doesNotContainKey("success");
    assertThat(new URL(savedRequest.getRedirectUrl())).hasQuery("foo=bar&success");
  }

  // gh-13438
  @Test
  public void getRedirectUrlWhenQueryAlreadyHasSuccessThenDoesNotAdd() throws Exception {
    MockRequest request = new MockRequest();
    request.setQueryString("foo=bar&success");
    DefaultSavedRequest savedRequest = new DefaultSavedRequest(new MockServerHttpExchange(request), "success");
    assertThat(savedRequest.getRedirectUrl()).contains("foo=bar&success");
  }

}
