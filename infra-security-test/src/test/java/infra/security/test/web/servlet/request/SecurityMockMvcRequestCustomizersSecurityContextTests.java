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

package infra.security.test.web.servlet.request;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.security.core.context.SecurityContext;
import infra.security.test.context.TestSecurityContextHolder;
import infra.security.test.web.support.WebTestUtils;
import infra.security.web.context.SecurityContextRepository;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.securityContext;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
public class SecurityMockMvcRequestCustomizersSecurityContextTests {

  @Captor
  private ArgumentCaptor<SecurityContext> contextCaptor;

  @Mock
  private SecurityContextRepository repository;

  private MockRequest request;

  @Mock
  private SecurityContext expectedContext;

  @Mock
  private MockedStatic<WebTestUtils> webTestUtils;

  @BeforeEach
  public void setup() {
    this.request = new MockRequest();
    this.webTestUtils.when(() -> WebTestUtils.getSecurityContextRepository(this.request))
            .thenReturn(this.repository);
  }

  @AfterEach
  public void cleanup() {
    TestSecurityContextHolder.clearContext();
  }

  @Test
  public void userDetails() {
    MockServerHttpExchange httpContext = new MockServerHttpExchange(request);
    securityContext(this.expectedContext).customize(this.request, httpContext);
    verify(this.repository).saveContext(this.contextCaptor.capture(), eq(httpContext));
    SecurityContext context = this.contextCaptor.getValue();
    assertThat(context).isSameAs(this.expectedContext);
  }

}
