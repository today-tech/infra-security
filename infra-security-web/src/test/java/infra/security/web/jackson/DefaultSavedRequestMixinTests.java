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

package infra.security.web.jackson;

import org.json.JSONException;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import java.io.IOException;
import java.util.Collections;
import java.util.Locale;

import infra.http.HttpCookie;
import infra.http.HttpMethod;
import infra.security.web.savedrequest.DefaultSavedRequest;
import infra.security.web.util.UrlUtils;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.api.Cookie;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Jitendra Singh
 */
public class DefaultSavedRequestMixinTests extends AbstractMixinTests {

  private static final String COOKIES_JSON = "[\"java.util.ArrayList\", [{"
          + "\"@class\": \"infra.http.HttpCookie\", "
          + "\"name\": \"SESSION\", "
          + "\"value\": \"123456789\""
          + "}]]";
  private static final String REQUEST_JSON = "{" +
          "\"@class\": \"infra.security.web.savedrequest.DefaultSavedRequest\", "
          + "\"cookies\": " + COOKIES_JSON + ","
          + "\"locales\": [\"java.util.ArrayList\", [\"en\"]], "
          + "\"headers\": {\"@class\": \"java.util.TreeMap\", \"x-auth-token\": [\"java.util.ArrayList\", [\"12\"]]}, "
          + "\"parameters\": {\"@class\": \"infra.util.LinkedMultiValueMap\"},"
          + "\"method\": \"GET\", "
          + "\"queryString\": null, "
          + "\"requestURI\": \"\", "
          + "\"requestURL\": \"http://localhost\", "
          + "\"scheme\": \"http\", "
          + "\"serverName\": \"localhost\", "
          + "\"serverPort\": 80"
          + "}";
  private static final String REQUEST_WITH_MATCHING_REQUEST_PARAM_NAME_JSON = "{" +
          "\"@class\": \"infra.security.web.savedrequest.DefaultSavedRequest\", "
          + "\"cookies\": " + COOKIES_JSON + ","
          + "\"locales\": [\"java.util.ArrayList\", [\"en\"]], "
          + "\"headers\": {\"@class\": \"java.util.TreeMap\", \"x-auth-token\": [\"java.util.ArrayList\", [\"12\"]]}, "
          + "\"parameters\": {\"@class\": \"infra.util.LinkedMultiValueMap\"},"
          + "\"contextPath\": \"\", "
          + "\"method\": \"GET\","
          + "\"queryString\": null, "
          + "\"requestURI\": \"\", "
          + "\"requestURL\": \"http://localhost\", "
          + "\"scheme\": \"http\", "
          + "\"serverName\": \"localhost\", "
          + "\"serverPort\": 80, "
          + "\"matchingRequestParameterName\": \"success\""
          + "}";

  @Test
  public void matchRequestBuildWithConstructorAndBuilder() {
    DefaultSavedRequest request = new DefaultSavedRequest.Builder()
            .setCookies(Collections.singletonList(new HttpCookie("SESSION", "123456789")))
            .setHeaders(Collections.singletonMap("x-auth-token", Collections.singletonList("12")))
            .setScheme("http")
            .setRequestURL("http://localhost")
            .setServerName("localhost")
            .setRequestURI("")
            .setLocales(Collections.singletonList(new Locale("en")))
            .build();
    MockRequest mockRequest = new MockRequest();
    mockRequest.setCookies(new Cookie("SESSION", "123456789"));
    mockRequest.addHeader("x-auth-token", "12");
    String currentUrl = UrlUtils.buildFullRequestUrl(new MockServerHttpExchange(mockRequest));
    assertThat(request.getRedirectUrl().equals(currentUrl)).isTrue();
  }

  @Test
  public void serializeDefaultRequestBuildWithConstructorTest() throws IOException, JSONException {
    MockRequest request = new MockRequest();
    request.addHeader("x-auth-token", "12");
    MockServerHttpExchange requestToWrite = new MockServerHttpExchange(request);
    requestToWrite.setLocale(Locale.ENGLISH);
    requestToWrite.addRequestCookies(new HttpCookie("SESSION", "123456789"));

    DefaultSavedRequest value = new DefaultSavedRequest(requestToWrite);
    String actualString = this.mapper.writerWithDefaultPrettyPrinter()
            .writeValueAsString(value);
    JSONAssert.assertEquals(REQUEST_JSON, actualString, true);
  }

  @Test
  public void serializeDefaultRequestBuildWithBuilderTest() throws IOException, JSONException {
    DefaultSavedRequest request = new DefaultSavedRequest.Builder()
            .setCookies(Collections.singletonList(new HttpCookie("SESSION", "123456789")))
            .setHeaders(Collections.singletonMap("x-auth-token", Collections.singletonList("12")))
            .setScheme("http")
            .setRequestURL("http://localhost")
            .setServerName("localhost")
            .setRequestURI("")
            .setMethod(HttpMethod.GET)
            .setLocales(Collections.singletonList(new Locale("en")))
            .build();
    String actualString = this.mapper.writerWithDefaultPrettyPrinter().writeValueAsString(request);
    JSONAssert.assertEquals(REQUEST_JSON, actualString, true);
  }

  @Test
  public void deserializeDefaultSavedRequest() {
    DefaultSavedRequest request = (DefaultSavedRequest) this.mapper.readValue(REQUEST_JSON, Object.class);
    assertThat(request).isNotNull();
    assertThat(request.getCookies()).hasSize(1);
    assertThat(request.getLocales()).hasSize(1).contains(new Locale("en"));
    assertThat(request.getHeaderNames()).hasSize(1).contains("x-auth-token");
    assertThat(request.getHeaderValues("x-auth-token")).hasSize(1).contains("12");
  }

  @Test
  public void deserializeWhenMatchingRequestParameterNameThenRedirectUrlContainsParam() {
    DefaultSavedRequest request = (DefaultSavedRequest) this.mapper.readValue(REQUEST_WITH_MATCHING_REQUEST_PARAM_NAME_JSON, Object.class);
    assertThat(request.getRedirectUrl()).isEqualTo("http://localhost?success");
  }

  @Test
  public void deserializeWhenNullMatchingRequestParameterNameThenRedirectUrlDoesNotContainParam() {
    DefaultSavedRequest request = (DefaultSavedRequest) this.mapper.readValue(REQUEST_JSON, Object.class);
    assertThat(request.getRedirectUrl()).isEqualTo("http://localhost");
  }

}
