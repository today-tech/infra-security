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

package infra.security.web.access;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.http.HttpStatus;
import infra.security.access.AccessDeniedException;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

@ExtendWith(MockitoExtension.class)
public class HttpStatusAccessDeniedHandlerTests {

  private HttpStatus httpStatus = HttpStatus.FORBIDDEN;

  private HttpStatusAccessDeniedHandler handler = new HttpStatusAccessDeniedHandler(this.httpStatus);

  private AccessDeniedException exception = new AccessDeniedException("Forbidden");

  @Test
  public void constructorHttpStatusWhenNullThenException() {
    assertThatIllegalArgumentException().isThrownBy(() -> new HttpStatusAccessDeniedHandler(null));
  }

  @Test
  public void commenceThenStatusSet() throws Exception {
    MockResponse response = new MockResponse();
    ServerHttpExchange request = new MockServerHttpExchange(new MockRequest(), response);
    this.handler.handle(request, this.exception);
    assertThat(response.getStatus()).isEqualTo(httpStatus.value());
  }

}
