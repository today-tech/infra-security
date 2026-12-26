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

import org.junit.jupiter.api.Test;

import infra.http.HttpStatus;
import infra.security.core.Authentication;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;

/**
 * @author Gunnar Hillert
 */
public class HttpStatusReturningLogoutSuccessHandlerTests {

  @Test
  public void testDefaultHttpStatusBeingReturned() throws Exception {
    final HttpStatusReturningLogoutSuccessHandler lsh = new HttpStatusReturningLogoutSuccessHandler();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    lsh.onLogoutSuccess(new MockServerHttpExchange(request, response), mock(Authentication.class));
    assertThat(request.getSession(false)).isNull();
    assertThat(response.getRedirectedUrl()).isNull();
    assertThat(response.getForwardedUrl()).isNull();
    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
  }

  @Test
  public void testCustomHttpStatusBeingReturned() throws Exception {
    final HttpStatusReturningLogoutSuccessHandler lsh = new HttpStatusReturningLogoutSuccessHandler(
            HttpStatus.NO_CONTENT);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    lsh.onLogoutSuccess(new MockServerHttpExchange(request, response), mock(Authentication.class));
    assertThat(request.getSession(false)).isNull();
    assertThat(response.getRedirectedUrl()).isNull();
    assertThat(response.getForwardedUrl()).isNull();
    assertThat(response.getStatus()).isEqualTo(HttpStatus.NO_CONTENT.value());
  }

  @Test
  public void testThatSettNullHttpStatusThrowsException() {
    assertThatIllegalArgumentException().isThrownBy(() -> new HttpStatusReturningLogoutSuccessHandler(null))
            .withMessage("The provided HttpStatus is required");
  }

}
