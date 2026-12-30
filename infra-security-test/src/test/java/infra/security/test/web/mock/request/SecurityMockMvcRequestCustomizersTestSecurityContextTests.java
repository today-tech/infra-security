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

package infra.security.test.web.mock.request;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.security.core.context.SecurityContext;
import infra.security.test.context.TestSecurityContextHolder;
import infra.security.test.web.support.WebTestUtils;
import infra.security.web.context.SecurityContextRepository;
import infra.web.mock.MockServerHttpExchange;

import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.testSecurityContext;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
public class SecurityMockMvcRequestCustomizersTestSecurityContextTests {

  @Mock
  private SecurityContext context;

  @Mock
  private SecurityContextRepository repository;

  @Mock
  private MockedStatic<WebTestUtils> webTestUtils;

  private final MockServerHttpExchange exchange = new MockServerHttpExchange();

  @AfterEach
  public void cleanup() {
    TestSecurityContextHolder.clearContext();
  }

  @Test
  public void testSecurityContextSaves() {
    TestSecurityContextHolder.setContext(this.context);
    this.webTestUtils.when(() -> WebTestUtils.getSecurityContextRepository(this.exchange))
            .thenReturn(this.repository);
    testSecurityContext().customize(this.exchange.getRequest(), this.exchange);
    verify(this.repository).saveContext(eq(this.context), eq(this.exchange));
  }

  // Ensure it does not fail if TestSecurityContextHolder is not initialized
  @Test
  public void testSecurityContextNoContext() {
    testSecurityContext().customize(this.exchange.getRequest(), this.exchange);
    this.webTestUtils.verifyNoInteractions();
    verify(this.repository, never()).saveContext(any(SecurityContext.class), eq(this.exchange));
  }

}
