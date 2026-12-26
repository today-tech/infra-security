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

package infra.security.scheduling;

import org.jspecify.annotations.Nullable;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ScheduledFuture;

import infra.core.task.TaskExecutor;
import infra.util.Assert;
import infra.scheduling.TaskScheduler;
import infra.scheduling.Trigger;
import infra.security.concurrent.DelegatingSecurityContextRunnable;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;

/**
 * An implementation of {@link TaskScheduler} invoking it whenever the trigger indicates a
 * next execution time.
 *
 * @author Richard Valdivieso
 */
public class DelegatingSecurityContextTaskScheduler implements TaskScheduler {

  private final TaskScheduler delegate;

  private final @Nullable SecurityContext securityContext;

  /**
   * Creates a new {@link DelegatingSecurityContextTaskScheduler} that uses the
   * specified {@link SecurityContext}.
   *
   * @param delegateTaskScheduler the {@link TaskScheduler} to delegate to. Cannot be
   * null.
   * @param securityContext the {@link SecurityContext} to use for each
   * {@link DelegatingSecurityContextRunnable} or null to default to the current
   * {@link SecurityContext}
   */
  public DelegatingSecurityContextTaskScheduler(TaskScheduler delegateTaskScheduler,
          @Nullable SecurityContext securityContext) {
    Assert.notNull(delegateTaskScheduler, "delegateTaskScheduler is required");
    this.delegate = delegateTaskScheduler;
    this.securityContext = securityContext;
  }

  /**
   * Creates a new {@link DelegatingSecurityContextTaskScheduler} that uses the current
   * {@link SecurityContext} from the {@link SecurityContextHolder}.
   *
   * @param delegate the {@link TaskExecutor} to delegate to. Cannot be null.
   */
  public DelegatingSecurityContextTaskScheduler(TaskScheduler delegate) {
    this(delegate, null);
  }

  @Override
  public @Nullable ScheduledFuture<?> schedule(Runnable task, Trigger trigger) {
    return this.delegate.schedule(wrap(task), trigger);
  }

  @Override
  public ScheduledFuture<?> scheduleAtFixedRate(Runnable task, long period) {
    return this.delegate.scheduleAtFixedRate(wrap(task), period);
  }

  @Override
  public ScheduledFuture<?> scheduleWithFixedDelay(Runnable task, long delay) {
    return this.delegate.scheduleWithFixedDelay(wrap(task), delay);
  }

  @Override
  public ScheduledFuture<?> schedule(Runnable task, Instant startTime) {
    return this.delegate.schedule(wrap(task), startTime);
  }

  @Override
  public ScheduledFuture<?> scheduleAtFixedRate(Runnable task, Instant startTime, Duration period) {
    return this.delegate.scheduleAtFixedRate(wrap(task), startTime, period);
  }

  @Override
  public ScheduledFuture<?> scheduleAtFixedRate(Runnable task, Duration period) {
    return this.delegate.scheduleAtFixedRate(wrap(task), period);
  }

  @Override
  public ScheduledFuture<?> scheduleWithFixedDelay(Runnable task, Instant startTime, Duration delay) {
    return this.delegate.scheduleWithFixedDelay(wrap(task), startTime, delay);
  }

  @Override
  public ScheduledFuture<?> scheduleWithFixedDelay(Runnable task, Duration delay) {
    return this.delegate.scheduleWithFixedDelay(wrap(task), delay);
  }

  @Override
  public Clock getClock() {
    return this.delegate.getClock();
  }

  private Runnable wrap(Runnable delegate) {
    return DelegatingSecurityContextRunnable.create(delegate, this.securityContext);
  }

}
