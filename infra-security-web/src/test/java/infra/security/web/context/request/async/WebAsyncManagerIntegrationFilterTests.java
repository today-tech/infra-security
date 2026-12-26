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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ThreadFactory;

import infra.core.task.SimpleAsyncTaskExecutor;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.web.ServerHttpExchange;
import infra.web.async.CallableProcessingInterceptor;
import infra.web.async.WebAsyncManager;
import infra.web.async.WebAsyncRequest;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.BDDMockito.given;

/**
 * @author Rob Winch
 *
 */
@ExtendWith(MockitoExtension.class)
public class WebAsyncManagerIntegrationFilterTests {

  @Mock
  private SecurityContext securityContext;

  @Mock
  private ServerHttpExchange request;

  @Mock
  private MockResponse response;

  @Mock
  private WebAsyncRequest asyncWebRequest;

  private WebAsyncManager asyncManager;

  private JoinableThreadFactory threadFactory;

  private MockFilterChain filterChain;

  private WebAsyncManagerIntegrationFilter filter;

  @BeforeEach
  public void setUp() {
    this.filterChain = new MockFilterChain();
    this.threadFactory = new JoinableThreadFactory();
    SimpleAsyncTaskExecutor executor = new SimpleAsyncTaskExecutor();
    executor.setThreadFactory(this.threadFactory);
    this.asyncManager = new WebAsyncManager(request);
    this.asyncManager.setTaskExecutor(executor);
    given(request.asyncManager()).willReturn(asyncManager);
    given(request.asyncRequest()).willReturn(asyncWebRequest);
    this.filter = new WebAsyncManagerIntegrationFilter();
  }

  @AfterEach
  public void clearSecurityContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void doFilterRegistersSecurityContextCallableProcessor() throws Exception {
    SecurityContextHolder.setContext(this.securityContext);
    this.asyncManager.registerCallableInterceptors(List.of(new CallableProcessingInterceptor() {
      @Override
      public <T> void postProcess(ServerHttpExchange request, Callable<T> task, Object concurrentResult) {
        assertThat(SecurityContextHolder.getContext())
                .isNotSameAs(WebAsyncManagerIntegrationFilterTests.this.securityContext);
      }
    }));
    this.filter.doFilter(this.request, this.filterChain);
    VerifyingCallable verifyingCallable = new VerifyingCallable();
    this.asyncManager.startCallableProcessing(verifyingCallable);
    this.threadFactory.join();
    assertThat(this.asyncManager.getConcurrentResult()).isSameAs(this.securityContext);
  }

  @Test
  public void doFilterRegistersSecurityContextCallableProcessorContextUpdated() throws Exception {
    SecurityContextHolder.setContext(SecurityContextHolder.createEmptyContext());
    this.asyncManager.registerCallableInterceptors(List.of(new CallableProcessingInterceptor() {
      @Override
      public <T> void postProcess(ServerHttpExchange request, Callable<T> task, Object concurrentResult) {
        assertThat(SecurityContextHolder.getContext())
                .isNotSameAs(WebAsyncManagerIntegrationFilterTests.this.securityContext);
      }
    }));
    this.filter.doFilter(this.request, this.filterChain);
    SecurityContextHolder.setContext(this.securityContext);
    VerifyingCallable verifyingCallable = new VerifyingCallable();
    this.asyncManager.startCallableProcessing(verifyingCallable);
    this.threadFactory.join();
    assertThat(this.asyncManager.getConcurrentResult()).isSameAs(this.securityContext);
  }

  private static final class JoinableThreadFactory implements ThreadFactory {

    private Thread t;

    @Override
    public Thread newThread(Runnable r) {
      this.t = new Thread(r);
      return this.t;
    }

    void join() throws InterruptedException {
      this.t.join();
    }

  }

  private class VerifyingCallable implements Callable<SecurityContext> {

    @Override
    public SecurityContext call() {
      return SecurityContextHolder.getContext();
    }

  }

}
