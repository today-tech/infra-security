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

package infra.security.web.authentication;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.http.HttpStatus;
import infra.security.core.AuthenticationException;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Rob Winch
 */
public class HttpStatusEntryPointTests {

  MockRequest request;

  MockResponse response;

  AuthenticationException authException;

  HttpStatusEntryPoint entryPoint;

  @SuppressWarnings("serial")
  @BeforeEach
  public void setup() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.authException = new AuthenticationException("") {
    };
    this.entryPoint = new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED);
  }

  @Test
  public void constructorNullStatus() {
    assertThatIllegalArgumentException().isThrownBy(() -> new HttpStatusEntryPoint(null));
  }

  @Test
  public void unauthorized() throws Exception {
    this.entryPoint.commence(new MockServerHttpExchange(this.request, this.response), this.authException);
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.UNAUTHORIZED.value());
  }

}
