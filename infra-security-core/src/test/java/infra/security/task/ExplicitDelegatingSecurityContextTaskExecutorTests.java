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

package infra.security.task;

import org.junit.jupiter.api.BeforeEach;
import org.mockito.Mock;
import infra.core.task.TaskExecutor;

import java.util.concurrent.Executor;

import infra.security.concurrent.AbstractDelegatingSecurityContextExecutorTests;
import infra.security.concurrent.DelegatingSecurityContextExecutor;
import infra.security.core.context.SecurityContext;

/**
 * Tests using an explicit {@link SecurityContext} on
 * {@link DelegatingSecurityContextTaskExecutor}.
 *
 * @author Rob Winch
 *
 */
public class ExplicitDelegatingSecurityContextTaskExecutorTests extends AbstractDelegatingSecurityContextExecutorTests {

  @Mock
  private TaskExecutor taskExecutorDelegate;

  @BeforeEach
  public void setUp() throws Exception {
    explicitSecurityContextSetup();
  }

  @Override
  protected Executor getExecutor() {
    return this.taskExecutorDelegate;
  }

  @Override
  protected DelegatingSecurityContextExecutor create() {
    return new DelegatingSecurityContextTaskExecutor(this.taskExecutorDelegate, this.securityContext);
  }

}
