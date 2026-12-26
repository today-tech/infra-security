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

import infra.security.web.authentication.WebAuthenticationDetails;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockSession;
import tools.jackson.core.JacksonException;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Jitendra Singh
 */
public class WebAuthenticationDetailsMixinTests extends AbstractMixinTests {

  private static final String AUTHENTICATION_DETAILS_JSON = "{"
          + "\"@class\": \"infra.security.web.authentication.WebAuthenticationDetails\","
          + "\"sessionId\": \"1\", "
          + "\"remoteAddress\": "
          + "\"/localhost\""
          + "}";

  @Test
  public void buildWebAuthenticationDetailsUsingDifferentConstructors() {
    MockRequest request = new MockRequest();
    request.setRemoteAddr("localhost");
    request.setSession(new MockSession("1"));
    WebAuthenticationDetails details = new WebAuthenticationDetails(new MockServerHttpExchange(request));
    WebAuthenticationDetails authenticationDetails = this.mapper.readValue(AUTHENTICATION_DETAILS_JSON, WebAuthenticationDetails.class);
    assertThat(details.equals(authenticationDetails));
  }

  @Test
  public void webAuthenticationDetailsSerializeTest() throws JacksonException, JSONException {
    MockRequest request = new MockRequest();
    request.setRemoteAddr("/localhost");
    request.setSession(new MockSession("1"));
    WebAuthenticationDetails details = new WebAuthenticationDetails(new MockServerHttpExchange(request));
    String actualJson = this.mapper.writeValueAsString(details);
    JSONAssert.assertEquals(AUTHENTICATION_DETAILS_JSON, actualJson, true);
  }

  @Test
  public void webAuthenticationDetailsJacksonSerializeTest() throws JacksonException, JSONException {
    WebAuthenticationDetails details = new WebAuthenticationDetails("/localhost", "1");
    String actualJson = this.mapper.writeValueAsString(details);
    JSONAssert.assertEquals(AUTHENTICATION_DETAILS_JSON, actualJson, true);
  }

  @Test
  public void webAuthenticationDetailsDeserializeTest() {
    WebAuthenticationDetails details = this.mapper.readValue(AUTHENTICATION_DETAILS_JSON, WebAuthenticationDetails.class);
    assertThat(details).isNotNull();
    assertThat(details.getRemoteAddress()).isEqualTo("/localhost");
    assertThat(details.getSessionId()).isEqualTo("1");
  }

}
