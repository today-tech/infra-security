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

package infra.security.web.context.request.async;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.concurrent.Callable;

import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.web.ServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Rob Winch
 *
 */
@ExtendWith(MockitoExtension.class)
public class SecurityContextCallableProcessingInterceptorTests {

  @Mock
  private SecurityContext securityContext;

  @Mock
  private Callable<?> callable;

  @Mock
  private ServerHttpExchange webRequest;

  @AfterEach
  public void clearSecurityContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void constructorNull() {
    assertThatIllegalArgumentException().isThrownBy(() -> new SecurityContextCallableProcessingInterceptor(null));
  }

  @Test
  public void currentSecurityContext() throws Exception {
    SecurityContextCallableProcessingInterceptor interceptor = new SecurityContextCallableProcessingInterceptor();
    SecurityContextHolder.setContext(this.securityContext);
    interceptor.beforeConcurrentHandling(this.webRequest, this.callable);
    SecurityContextHolder.clearContext();
    interceptor.preProcess(this.webRequest, this.callable);
    assertThat(SecurityContextHolder.getContext()).isSameAs(this.securityContext);
    interceptor.postProcess(this.webRequest, this.callable, null);
    assertThat(SecurityContextHolder.getContext()).isNotSameAs(this.securityContext);
  }

  @Test
  public void specificSecurityContext() throws Exception {
    SecurityContextCallableProcessingInterceptor interceptor = new SecurityContextCallableProcessingInterceptor(
            this.securityContext);
    interceptor.preProcess(this.webRequest, this.callable);
    assertThat(SecurityContextHolder.getContext()).isSameAs(this.securityContext);
    interceptor.postProcess(this.webRequest, this.callable, null);
    assertThat(SecurityContextHolder.getContext()).isNotSameAs(this.securityContext);
  }

}
